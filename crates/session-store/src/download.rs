//! Single-use download staging. Only ciphertext is written, without a pathname.
use super::*;
use std::io::{Read, Seek};

pub const CHUNK: usize = 64 * 1024;
pub const CAPACITY: usize = 64 * 1024 * 1024;
// Keep each file below the controller's existing 8 MiB RLIMIT_FSIZE, including tags.
const PER_FILE: usize = 64;
const KEY: usize = 32;

pub struct Staging {
    files: Vec<File>,
    memory: LockedBytes,
    length: usize,
    received: usize,
    hash: Sha256,
    complete: Option<[u8; 32]>,
    failed: bool,
}

impl Staging {
    pub fn new(directory: &Path, length: usize) -> Result<Self> {
        if !(1..=CAPACITY).contains(&length) {
            return Err("invalid download size".into());
        }
        verify_directory(directory)?;
        let mut memory = LockedBytes::new(KEY + CHUNK)?;
        random_bytes(&mut memory.bytes_mut()[..KEY])?;
        let mut files = Vec::new();
        for _ in 0..length.div_ceil(CHUNK * PER_FILE) {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_TMPFILE | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .mode(0o600)
                .open(directory)
                .map_err(error)?;
            let m = file.metadata().map_err(error)?;
            if !m.is_file() || m.nlink() != 0 || m.mode() & 0o077 != 0 {
                return Err("unsafe anonymous file".into());
            }
            files.push(file);
        }
        Ok(Self {
            files,
            memory,
            length,
            received: 0,
            hash: Sha256::new(),
            complete: None,
            failed: false,
        })
    }

    // A fresh random key per transfer. Each record index is encrypted once under it.
    fn nonce(index: usize) -> XNonce {
        let mut nonce = XNonce::default();
        nonce[..8].copy_from_slice(&(index as u64).to_le_bytes());
        nonce
    }

    pub fn append(&mut self, mut part: &[u8]) -> Result<()> {
        if self.failed || self.complete.is_some() || part.len() > self.length - self.received {
            self.failed = true;
            return Err("download staging overflow or closed".into());
        }
        // Any I/O failure permanently poisons this key / nonce sequence.
        self.failed = true;
        self.hash.update(part);
        while !part.is_empty() {
            let index = self.received / CHUNK;
            let used = self.received % CHUNK;
            let n = part.len().min(CHUNK - used);
            let (key, buf) = self.memory.bytes_mut().split_at_mut(KEY);
            buf[used..used + n].copy_from_slice(&part[..n]);
            self.received += n;
            part = &part[n..];
            if used + n == CHUNK || self.received == self.length {
                let chunk = &mut buf[..used + n];
                let tag = XChaCha20Poly1305::new((&*key).into())
                    .encrypt_in_place_detached(
                        &Self::nonce(index),
                        &self.length.to_le_bytes(),
                        chunk,
                    )
                    .map_err(|_| "download encryption failed")?;
                let file = &mut self.files[index / PER_FILE];
                file.write_all(chunk).map_err(error)?;
                file.write_all(&tag).map_err(error)?;
            }
        }
        self.failed = false;
        Ok(())
    }

    pub fn confirm(&mut self, digest: &[u8; 32]) -> Result<()> {
        if self.failed
            || self.complete.is_some()
            || self.received != self.length
            || self.hash.clone().finalize()[..] != digest[..]
        {
            self.failed = true;
            return Err("incomplete or invalid download".into());
        }
        self.complete = Some(*digest);
        Ok(())
    }

    pub fn confirmed(&self) -> Result<(usize, [u8; 32])> {
        self.complete
            .filter(|_| !self.failed)
            .map(|hash| (self.length, hash))
            .ok_or_else(|| "unconfirmed download".into())
    }

    /// Consume exactly once. The receiver must commit only after final digest verification.
    pub fn replay(mut self, mut send: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        self.confirmed()?;
        let (key, buf) = self.memory.bytes_mut().split_at_mut(KEY);
        let cipher = XChaCha20Poly1305::new((&*key).into());
        for (i, file) in self.files.iter_mut().enumerate() {
            let bytes = (self.length - i * PER_FILE * CHUNK).min(PER_FILE * CHUNK);
            if file.metadata().map_err(error)?.len() != (bytes + 16 * bytes.div_ceil(CHUNK)) as u64
            {
                return Err("download record length".into());
            }
            file.rewind().map_err(error)?;
            for j in 0..bytes.div_ceil(CHUNK) {
                let chunk = &mut buf[..(bytes - j * CHUNK).min(CHUNK)];
                let mut tag = Tag::default();
                file.read_exact(chunk).map_err(error)?;
                file.read_exact(&mut tag).map_err(error)?;
                cipher
                    .decrypt_in_place_detached(
                        &Self::nonce(i * PER_FILE + j),
                        &self.length.to_le_bytes(),
                        chunk,
                        &tag,
                    )
                    .map_err(|_| "invalid download record")?;
                send(chunk)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory() -> PathBuf {
        let path = std::env::temp_dir().join(host_security::random_id().unwrap());
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        path
    }

    #[test]
    fn streamed_roundtrip() {
        let dir = directory();
        let block = [42; CHUNK];
        for size in [
            1,
            CHUNK - 1,
            CHUNK,
            CHUNK + 1,
            if cfg!(debug_assertions) {
                CHUNK * 2 + 1
            } else {
                CAPACITY
            },
        ] {
            let mut s = Staging::new(&dir, size).unwrap();
            let mut hash = Sha256::new();
            for start in (0..size).step_by(CHUNK - 1) {
                let part = &block[..(size - start).min(CHUNK - 1)];
                s.append(part).unwrap();
                hash.update(part);
            }
            s.confirm(&hash.finalize().into()).unwrap();
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
            let mut received = 0;
            s.replay(|chunk| {
                assert_eq!(chunk, &block[..chunk.len()]);
                received += chunk.len();
                Ok(())
            })
            .unwrap();
            assert_eq!(received, size);
        }
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn reject_corruption_and_incomplete_input() {
        let dir = directory();
        for size in [0, CAPACITY + 1] {
            assert!(Staging::new(&dir, size).is_err());
        }
        let mut short = Staging::new(&dir, 2).unwrap();
        short.append(&[1]).unwrap();
        assert!(short.confirm(&[0; 32]).is_err());
        assert!(short.replay(|_| panic!()).is_err());
        let mut invalid = Staging::new(&dir, 1).unwrap();
        assert!(invalid.append(&[1, 2]).is_err());
        assert!(invalid.append(&[1]).is_err());
        for truncate in [true, false] {
            let mut s = Staging::new(&dir, 1).unwrap();
            s.append(&[1]).unwrap();
            s.confirm(&Sha256::digest([1]).into()).unwrap();
            let file = &s.files[0];
            if truncate {
                file.set_len(1).unwrap();
            } else {
                let mut b = [0];
                file.read_exact_at(&mut b, 0).unwrap();
                file.write_all_at(&[b[0] ^ 1], 0).unwrap();
            }
            assert!(s.replay(|_| panic!()).is_err());
        }
        fs::remove_dir(dir).unwrap();
    }
}
