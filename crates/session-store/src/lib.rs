//! Authenticated encrypted per-session COW blocks, never persistent keys.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use chacha20poly1305::{AeadInPlace, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use host_security::{LockedBytes, ProtectedController, Result, random_bytes, valid_id};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const BLOCK_SIZE: usize = 4096;
pub mod download;
mod ext2;
pub mod vault_custody;
pub const BASE_BLOCKS: usize = 64;
const BASE_FILE: &str = "linux-ext2-v1.img";
const RECORD_LIMIT: u64 = 256;
const HEADER_SIZE: usize = 8 + 16 + 32 + 8 + 8 + 24 + 16;
const RECORD_SIZE: usize = HEADER_SIZE + BLOCK_SIZE;
const MAGIC: &[u8; 8] = b"VMCOW001";

fn error<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}
fn secure_file(path: &Path, create: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(create)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    if create {
        options.create_new(true).mode(0o600);
    }
    let file = options.open(path).map_err(error)?;
    let metadata = file.metadata().map_err(error)?;
    // SAFETY: scalar credential query, no memory access.
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err("unsafe store file ownership/type".into());
    }
    Ok(file)
}
fn sync_dir(path: &Path) -> Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .and_then(|f| f.sync_all())
        .map_err(error)
}
fn verify_directory(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(error)?;
    // SAFETY: scalar credential query.
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o777 != 0o700 {
        return Err("store directory must be an owned 0700 directory".into());
    }
    Ok(())
}
fn expected_base() -> Vec<u8> {
    let mut image = vec![0; BLOCK_SIZE * BASE_BLOCKS];
    for &(offset, len, byte) in ext2::RUNS {
        let start = usize::from(offset);
        image[start..start + usize::from(len)].fill(byte);
    }
    image
}
fn hash_file(file: &File) -> Result<[u8; 32]> {
    if file.metadata().map_err(error)?.len() != (BASE_BLOCKS * BLOCK_SIZE) as u64 {
        return Err("invalid base image length".into());
    }
    let mut digest = Sha256::new();
    let mut block = [0; BLOCK_SIZE];
    for i in 0..BASE_BLOCKS {
        file.read_exact_at(&mut block, (i * BLOCK_SIZE) as u64)
            .map_err(error)?;
        digest.update(block);
    }
    Ok(digest.finalize().into())
}

pub struct SessionRoot {
    path: PathBuf,
    _lock: File,
    base: File,
    base_hash: [u8; 32],
}
impl SessionRoot {
    pub fn open(path: &Path, _protection: &ProtectedController) -> Result<Self> {
        Self::open_inner(path)
    }
    fn open_inner(path: &Path) -> Result<Self> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path).map_err(error)?;
        verify_directory(path)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path.join("manager.lock"))
            .map_err(error)?;
        let lock_meta = lock.metadata().map_err(error)?;
        // SAFETY: scalar credential query.
        let uid = unsafe { libc::geteuid() };
        if !lock_meta.is_file() || lock_meta.nlink() != 1 || lock_meta.uid() != uid {
            return Err("unsafe manager lock ownership/type".into());
        }
        // SAFETY: advisory exclusive lock on our owned live lock descriptor.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("another session manager is active".into());
        }
        match fs::symlink_metadata(path.join("BLOCKED")) {
            Ok(_) => return Err("storage quarantined; manual review required".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
        builder.create(path.join("sessions")).map_err(error)?;
        verify_directory(&path.join("sessions"))?;
        let base_path = path.join(BASE_FILE);
        if !base_path.exists() {
            let mut file = secure_file(&base_path, true)?;
            file.write_all(&expected_base()).map_err(error)?;
            file.sync_all().map_err(error)?;
            file.set_permissions(fs::Permissions::from_mode(0o400))
                .map_err(error)?;
            sync_dir(path)?;
        }
        let base = secure_file(&base_path, false)?;
        let base_hash = hash_file(&base)?;
        if base_hash != ext2::DIGEST {
            return Err("base image integrity failure".into());
        }
        if !path.join("canary").exists() {
            let mut file = secure_file(&path.join("canary"), true)?;
            file.write_all(b"VM_STAGE3_HOST_CANARY\n").map_err(error)?;
            file.sync_all().map_err(error)?;
        }
        Ok(Self {
            path: path.to_owned(),
            _lock: lock,
            base,
            base_hash,
        })
    }
    pub fn pending(&self) -> Result<Vec<String>> {
        let mut output = Vec::new();
        for entry in fs::read_dir(self.path.join("sessions")).map_err(error)? {
            let entry = entry.map_err(error)?;
            let id = entry
                .file_name()
                .to_str()
                .ok_or("non-UTF8 session ID")?
                .to_string();
            if !valid_id(&id) || !entry.file_type().map_err(error)?.is_dir() {
                return Err("unexpected session entry; recovery blocked".into());
            }
            verify_directory(&entry.path())?;
            output.push(id);
        }
        Ok(output)
    }
    pub fn create(&self, id: &str) -> Result<CowSession<'_>> {
        if !valid_id(id) || !self.pending()?.is_empty() {
            return Err("unfinished session or invalid ID; recovery required".into());
        }
        let directory = self.path.join("sessions").join(id);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(error)?;
        sync_dir(&self.path.join("sessions"))?;
        let mut journal = secure_file(&directory.join("journal"), true)?;
        journal
            .write_all(format!("VMS1\n{id}\nkey=volatile-only\n").as_bytes())
            .map_err(error)?;
        journal.sync_all().map_err(error)?;
        let overlay = secure_file(&directory.join("overlay.cow"), true)?;
        sync_dir(&directory)?;
        let key = LockedBytes::random_key()?;
        let mut identity = [0; 16];
        random_bytes(&mut identity)?;
        Ok(CowSession {
            root: self,
            directory,
            overlay: Some(overlay),
            key: Some(key),
            identity,
            map: BTreeMap::new(),
            records: 0,
            poisoned: false,
        })
    }
    /// Caller must independently confirm the associated worker scope is empty.
    pub fn retire_orphan_after_worker_exit(&self, id: &str) -> Result<()> {
        if !valid_id(id) {
            return Err("invalid recovery ID".into());
        }
        let path = self.path.join("sessions").join(id);
        verify_directory(&path)?;
        for entry in fs::read_dir(&path).map_err(error)? {
            let entry = entry.map_err(error)?;
            let name = entry.file_name();
            if name != "journal" && name != "overlay.cow" {
                self.quarantine()?;
                return Err("unknown recovery file; quarantined".into());
            }
            let m = fs::symlink_metadata(entry.path()).map_err(error)?;
            // SAFETY: scalar credential query.
            let uid = unsafe { libc::geteuid() };
            if !m.is_file() || m.nlink() != 1 || m.uid() != uid {
                self.quarantine()?;
                return Err("unsafe recovery file; quarantined".into());
            }
        }
        for name in ["overlay.cow", "journal"] {
            let file = path.join(name);
            match fs::symlink_metadata(&file) {
                Ok(_) => fs::remove_file(&file).map_err(error)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        sync_dir(&path)?;
        fs::remove_dir(&path).map_err(error)?;
        sync_dir(&self.path.join("sessions"))?;
        self.verify_base()
    }
    pub fn verify_base(&self) -> Result<()> {
        // Open a new descriptor so hashing starts at zero independently.
        let base = secure_file(&self.path.join(BASE_FILE), false)?;
        if hash_file(&base)? != self.base_hash {
            self.quarantine()?;
            return Err("base integrity changed; quarantined".into());
        }
        Ok(())
    }
    pub fn quarantine(&self) -> Result<()> {
        let path = self.path.join("BLOCKED");
        match fs::symlink_metadata(&path) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut f = secure_file(&path, true)?;
                f.write_all(b"disposal/integrity uncertain\n")
                    .map_err(error)?;
                f.sync_all().map_err(error)?;
                sync_dir(&self.path)?;
                Ok(())
            }
            Err(e) => Err(e.to_string()),
        }
    }
}

pub struct CowSession<'a> {
    root: &'a SessionRoot,
    directory: PathBuf,
    overlay: Option<File>,
    key: Option<LockedBytes>,
    identity: [u8; 16],
    map: BTreeMap<u64, (u64, u64)>,
    records: u64,
    poisoned: bool,
}
impl CowSession<'_> {
    fn aad(&self, index: u64, sequence: u64) -> [u8; 72] {
        let mut aad = [0; 72];
        aad[..8].copy_from_slice(MAGIC);
        aad[8..24].copy_from_slice(&self.identity);
        aad[24..56].copy_from_slice(&self.root.base_hash);
        aad[56..64].copy_from_slice(&index.to_le_bytes());
        aad[64..72].copy_from_slice(&sequence.to_le_bytes());
        aad
    }
    fn cipher(&self) -> Result<XChaCha20Poly1305> {
        XChaCha20Poly1305::new_from_slice(self.key.as_ref().ok_or("session key destroyed")?.bytes())
            .map_err(|_| "invalid key".into())
    }
    fn check_index(&self, index: u64) -> Result<()> {
        if self.poisoned || self.key.is_none() {
            return Err("session is poisoned or disposed".into());
        }
        if index >= BASE_BLOCKS as u64 {
            return Err("block out of base range".into());
        }
        Ok(())
    }
    /// Validate real encrypted I/O without exposing a test write to the guest.
    /// The append counter is deliberately retained to prevent sequence reuse.
    pub fn preflight(&mut self) -> Result<()> {
        if self.records != 0 {
            return Err("preflight requires a fresh disk".into());
        }
        self.write_block(0, &[0x5a; BLOCK_SIZE])?;
        if self.read_block(0)?.bytes() != [0x5a; BLOCK_SIZE] {
            return Err("encrypted session selftest failed".into());
        }
        self.map.clear();
        let mut initial = [0; BLOCK_SIZE];
        self.root
            .base
            .read_exact_at(&mut initial, 0)
            .map_err(error)?;
        if self.read_block(0)?.bytes() != initial {
            return Err("original disk block not restored".into());
        }
        Ok(())
    }
    pub fn write_block(&mut self, index: u64, bytes: &[u8]) -> Result<()> {
        self.check_index(index)?;
        if bytes.len() != BLOCK_SIZE || self.records >= RECORD_LIMIT {
            return Err("block length or session write budget exceeded".into());
        }
        let mut page = LockedBytes::new(BLOCK_SIZE)?;
        page.bytes_mut().copy_from_slice(bytes);
        let mut nonce = [0; 24];
        random_bytes(&mut nonce)?;
        let aad = self.aad(index, self.records);
        let cipher = self.cipher()?;
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), &aad, page.bytes_mut())
            .map_err(|_| "encryption failed")?;
        drop(cipher); // key copies inside the vetted cipher zeroize on Drop
        let file = self.overlay.as_mut().ok_or("overlay closed")?;
        let offset = self.records * RECORD_SIZE as u64;
        let result = (|| -> std::io::Result<()> {
            file.write_all(&aad)?;
            file.write_all(&nonce)?;
            file.write_all(&tag)?;
            file.write_all(page.bytes())?;
            file.sync_all()
        })();
        if let Err(e) = result {
            self.poisoned = true;
            return Err(format!("overlay write failed: {e}"));
        }
        self.map.insert(index, (offset, self.records));
        self.records += 1;
        Ok(())
    }
    pub fn read_block(&mut self, index: u64) -> Result<LockedBytes> {
        self.check_index(index)?;
        let result = self.read_inner(index);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn read_inner(&mut self, index: u64) -> Result<LockedBytes> {
        let mut page = LockedBytes::new(BLOCK_SIZE)?;
        if let Some(&(offset, sequence)) = self.map.get(&index) {
            let file = self.overlay.as_ref().ok_or("overlay closed")?;
            let mut header = [0; HEADER_SIZE];
            file.read_exact_at(&mut header, offset).map_err(error)?;
            let aad = self.aad(index, sequence);
            if header[..72] != aad {
                self.poisoned = true;
                return Err("overlay identity/index/sequence mismatch".into());
            }
            file.read_exact_at(page.bytes_mut(), offset + HEADER_SIZE as u64)
                .map_err(error)?;
            let cipher = self.cipher()?;
            if cipher
                .decrypt_in_place_detached(
                    XNonce::from_slice(&header[72..96]),
                    &aad,
                    page.bytes_mut(),
                    Tag::from_slice(&header[96..112]),
                )
                .is_err()
            {
                self.poisoned = true;
                return Err("overlay authentication failed".into());
            }
        } else {
            self.root
                .base
                .read_exact_at(page.bytes_mut(), index * BLOCK_SIZE as u64)
                .map_err(error)?;
        }
        Ok(page)
    }
    pub fn finish(mut self) -> Result<()> {
        self.key.take(); // wipe/unlock/unmap key before deleting any ciphertext
        let poisoned = self.poisoned;
        if let Some(file) = self.overlay.take() {
            if let Err(e) = file.sync_all() {
                drop(file);
                self.root.quarantine()?;
                return Err(e.to_string());
            }
            drop(file);
        }
        let id = self
            .directory
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("invalid session path")?;
        let result = self.root.retire_orphan_after_worker_exit(id);
        if result.is_err() || poisoned {
            self.root.quarantine()?;
        }
        if poisoned {
            return Err("session poisoned; storage quarantined".into());
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn root() -> (PathBuf, SessionRoot) {
        let path =
            std::env::temp_dir().join(format!("vm-cow-{}", host_security::random_id().unwrap()));
        let root = SessionRoot::open_inner(&path).unwrap();
        (path, root)
    }
    fn cleanup(path: PathBuf, root: SessionRoot) {
        drop(root);
        fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn storage_preflight_returns_a_clean_disk_and_keeps_sequence() {
        let (path, root) = root();
        let mut session = root.create("123456789abcdef0123456789abcdef0").unwrap();
        session.preflight().unwrap();
        assert!(session.preflight().is_err());
        for (i, expected) in expected_base()
            .as_chunks::<BLOCK_SIZE>()
            .0
            .iter()
            .enumerate()
        {
            assert_eq!(session.read_block(i as u64).unwrap().bytes(), expected);
        }
        session.write_block(0, &[77; BLOCK_SIZE]).unwrap();
        assert_eq!(session.map[&0].1, 1);
        assert_eq!(session.read_block(0).unwrap().bytes(), [77; BLOCK_SIZE]);
        session.finish().unwrap();
        cleanup(path, root);
    }
    #[test]
    fn encrypted_cow_preserves_base_and_discards_keyed_session() {
        let (path, root) = root();
        let id = "0123456789abcdef0123456789abcdef";
        let mut session = root.create(id).unwrap();
        let block = [0x5a; BLOCK_SIZE];
        session.write_block(2, &block).unwrap();
        assert_eq!(session.read_block(2).unwrap().bytes(), block);
        assert_eq!(
            session.read_block(1).unwrap().bytes(),
            &expected_base()[BLOCK_SIZE..2 * BLOCK_SIZE]
        );
        let disk = fs::read(path.join("sessions").join(id).join("overlay.cow")).unwrap();
        assert!(!disk.windows(BLOCK_SIZE).any(|window| window == block));
        assert!(session.write_block(BASE_BLOCKS as u64, &block).is_err());
        assert!(session.write_block(0, &[1]).is_err());
        session.finish().unwrap();
        assert!(root.pending().unwrap().is_empty());
        root.verify_base().unwrap();
        let mut next = root.create(id).unwrap();
        assert_eq!(
            next.read_block(2).unwrap().bytes(),
            &expected_base()[2 * BLOCK_SIZE..3 * BLOCK_SIZE]
        );
        next.finish().unwrap();
        cleanup(path, root);
    }
    #[test]
    fn ciphertext_tampering_poisoning_and_orphan_recovery_are_fail_closed() {
        let (path, root) = root();
        let id = "1123456789abcdef0123456789abcdef";
        let mut session = root.create(id).unwrap();
        session.write_block(0, &[0x33; BLOCK_SIZE]).unwrap();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.join("sessions").join(id).join("overlay.cow"))
            .unwrap();
        let mut orig = [0u8; 1];
        file.read_exact_at(&mut orig, HEADER_SIZE as u64 + 10)
            .unwrap();
        file.write_all_at(&[orig[0] ^ 0xff], HEADER_SIZE as u64 + 10)
            .unwrap();
        assert!(session.read_block(0).is_err());
        assert!(session.write_block(1, &[0; BLOCK_SIZE]).is_err());
        drop(session);
        assert!(root.create("2123456789abcdef0123456789abcdef").is_err());
        root.retire_orphan_after_worker_exit(id).unwrap();
        assert!(root.pending().unwrap().is_empty());
        cleanup(path, root);
    }
    #[test]
    fn unknown_orphan_entries_quarantine_without_following_paths() {
        let (path, root) = root();
        let id = "3123456789abcdef0123456789abcdef";
        drop(root.create(id).unwrap());
        std::os::unix::fs::symlink(
            "/etc/passwd",
            path.join("sessions").join(id).join("unexpected"),
        )
        .unwrap();
        assert!(root.retire_orphan_after_worker_exit(id).is_err());
        assert!(path.join("BLOCKED").exists());
        drop(root);
        assert!(SessionRoot::open_inner(&path).is_err());
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn replayed_record_and_truncated_storage_cannot_be_reused() {
        let (path, root_a) = root();
        let id = "4123456789abcdef0123456789abcdef";
        let file_path = path.join("sessions").join(id).join("overlay.cow");
        let mut session = root_a.create(id).unwrap();
        session.write_block(0, &[0x11; BLOCK_SIZE]).unwrap();
        let first = fs::read(&file_path).unwrap();
        session.write_block(0, &[0x22; BLOCK_SIZE]).unwrap();
        let file = OpenOptions::new().write(true).open(&file_path).unwrap();
        file.write_all_at(&first, RECORD_SIZE as u64).unwrap();
        assert!(session.read_block(0).is_err());
        assert!(session.read_block(1).is_err());
        // Finishing a poisoned session must fail closed and quarantine storage.
        assert!(session.finish().is_err());
        assert!(path.join("BLOCKED").exists());
        drop(root_a);
        fs::remove_dir_all(path).unwrap();

        let (path2, root_b) = root();
        let file_path2 = path2.join("sessions").join(id).join("overlay.cow");
        let mut session = root_b.create(id).unwrap();
        session.write_block(0, &[0x33; BLOCK_SIZE]).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&file_path2)
            .unwrap()
            .set_len(HEADER_SIZE as u64 + 2)
            .unwrap();
        assert!(session.read_block(0).is_err());
        assert!(session.write_block(1, &[0; BLOCK_SIZE]).is_err());
        assert!(session.finish().is_err());
        assert!(path2.join("BLOCKED").exists());
        drop(root_b);
        fs::remove_dir_all(path2).unwrap();
    }

    #[test]
    fn session_write_budget_is_enforced_without_growing_unbounded() {
        let (path, root) = root();
        let id = "5123456789abcdef0123456789abcdef";
        let mut session = root.create(id).unwrap();
        for _ in 0..RECORD_LIMIT {
            session.write_block(0, &[0x44; BLOCK_SIZE]).unwrap();
        }
        let file_path = path.join("sessions").join(id).join("overlay.cow");
        let before = fs::metadata(&file_path).unwrap().len();
        assert!(session.write_block(0, &[0; BLOCK_SIZE]).is_err());
        assert_eq!(fs::metadata(&file_path).unwrap().len(), before);
        session.finish().unwrap();
        cleanup(path, root);
    }

    fn run_fuzz_cow_aead(
        mut seed: u64,
        limit: Option<usize>,
        budget: Option<std::time::Duration>,
    ) -> u64 {
        let mut key = [0u8; 32];
        random_bytes(&mut key).unwrap();
        let cipher = XChaCha20Poly1305::new_from_slice(&key).unwrap();
        let mut aad = [0u8; 72];
        aad[..8].copy_from_slice(MAGIC);
        let nonce = [0x33u8; 24];
        let mut body = vec![0x5au8; BLOCK_SIZE];
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), &aad, &mut body)
            .unwrap();
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let deadline = budget.map(|t| std::time::Instant::now() + t);
        let mut iters = 0u64;
        loop {
            if let Some(max) = limit
                && iters >= max as u64
            {
                break;
            }
            if iters & 1023 == 0
                && let Some(end) = deadline
                && std::time::Instant::now() >= end
            {
                break;
            }
            let mut m_aad = aad;
            let mut m_nonce = nonce;
            let mut m_tag = tag;
            let mut m_body = body.clone();
            let bit = 1u8 << (next() % 8);
            let pos = next() as usize;
            match next() % 4 {
                0 => m_aad[pos % m_aad.len()] ^= bit,
                1 => m_nonce[pos % m_nonce.len()] ^= bit,
                2 => m_tag[pos % 16] ^= bit,
                _ => m_body[pos % BLOCK_SIZE] ^= bit,
            }
            assert!(
                cipher
                    .decrypt_in_place_detached(
                        XNonce::from_slice(&m_nonce),
                        &m_aad,
                        &mut m_body,
                        &m_tag,
                    )
                    .is_err()
            );
            iters += 1;
        }
        iters
    }

    #[test]
    fn fuzz_cow_record_authentication_rejects_any_mutation() {
        run_fuzz_cow_aead(0x9e37_79b9_7f4a_7c15, Some(10_000), None);
    }

    #[test]
    #[ignore]
    fn fuzz_long_cow_record_authentication() {
        let secs = std::env::var("MY_VM_FUZZ_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(10);
        let budget = std::time::Duration::from_secs((secs / 10).max(1));
        let seed = std::env::var("MY_VM_FUZZ_SEED")
            .ok()
            .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
            .filter(|&s| s != 0)
            .unwrap_or_else(|| {
                let mut raw = [0u8; 8];
                random_bytes(&mut raw).unwrap();
                u64::from_le_bytes(raw) | 1
            });
        let started = std::time::Instant::now();
        let iters = run_fuzz_cow_aead(seed, None, Some(budget));
        let elapsed = started.elapsed().as_secs_f64();
        println!(
            "[fuzz-long] target=cow_aead seed=0x{seed:016x} iters={iters} elapsed={elapsed:.2}s rate={:.0}/s",
            iters as f64 / elapsed.max(1e-6)
        );
    }
}
