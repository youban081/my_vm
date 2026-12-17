//! One single-use, bounded identity + input channel. Only the controller owns host secrets.
use super::Result;

pub const SIZE: u16 = 0x518;
pub const DATA: u16 = 0x51c;
const MAX: usize = 196608;
const IDENTITY_BYTES: usize = 28;
const WINE_SAMPLE_MAX: usize = 7_340_040;
const WOW_SAMPLE_MAX: usize = 100_663_304;
const WINE_RESULT_MAX: usize = 5_251_080;
const WOW_RESULT_MAX: usize = 67_117_064;
const CHUNK: usize = 65536;
const DOWNLOAD_RESULT_MAX: usize = 8 + 1_048_576 + 32;

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Standard,
    Wine,
    Wow,
    Download,
}

impl Mode {
    fn is_chunked(self) -> bool {
        matches!(self, Self::Wine | Self::Wow | Self::Download)
    }
    fn sample_max(self) -> usize {
        match self {
            Self::Wow => WOW_SAMPLE_MAX,
            Self::Wine => WINE_SAMPLE_MAX,
            Self::Standard | Self::Download => 1_048_576,
        }
    }
    fn result_max(self) -> usize {
        match self {
            Self::Wow => WOW_RESULT_MAX,
            Self::Wine => WINE_RESULT_MAX,
            Self::Download => DOWNLOAD_RESULT_MAX,
            Self::Standard => 139_272,
        }
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    #[default]
    Init,
    Identity,
    Sample,
    Profile,
    Result,
    Done,
}

#[derive(Default)]
pub struct Intake {
    mode: Mode,
    packet: Option<Vec<u8>>,
    cursor: usize,
    verified: usize,
    stage: Stage,
    result_len: Option<usize>,
}

impl Intake {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }
    pub fn start(&mut self, out: &mut [u8]) -> Result<()> {
        if out.len() != 4 {
            return Err("invalid intake query".into());
        }
        let (tag, next) = match self.stage {
            Stage::Init => (b"I", Stage::Identity),
            Stage::Identity if self.verified == IDENTITY_BYTES && self.echoed() => {
                (b"S", Stage::Sample)
            }
            Stage::Sample if self.verified > 0 && self.echoed() => (b"P", Stage::Profile),
            _ => return Err("unexpected intake stage query".into()),
        };
        // SAFETY: the connected, post-lock worker endpoint takes a one-byte request.
        if unsafe { libc::write(0, tag.as_ptr().cast(), 1) } != 1 {
            return Err("intake request failed".into());
        }
        // Release the large sample buffer before requesting the tiny profile so
        // worker RSS drops back to guest RAM during Wine/WoW64 execution.
        if next == Stage::Profile
            && let Some(mut old) = self.packet.take()
        {
            host_security::zeroize_slice(&mut old);
        }
        let mut bytes = self.packet.take().unwrap_or_default();
        bytes.resize(MAX + 1, 0);
        self.cursor = 0;
        self.verified = 0;
        // SAFETY: MAX plus one byte detects truncation.
        let n = unsafe { libc::read(0, bytes.as_mut_ptr().cast(), bytes.len()) };
        if !(1..=MAX as isize).contains(&n) {
            return Err("invalid intake size".into());
        }
        let mut n = n;
        if next == Stage::Sample && n == 8 && bytes.starts_with(b"BIN1") {
            let len =
                u32::from_le_bytes(bytes[4..8].try_into().map_err(|_| "code stream")?) as usize;
            if !(196609..=self.mode.sample_max()).contains(&len) {
                return Err("code stream quota".into());
            }
            bytes.resize(len, 0);
            let mut pos = 0;
            while pos < len {
                let mut request = [b'C', 0, 0, 0, 0];
                request[1..].copy_from_slice(&(pos as u32).to_le_bytes());
                let size = (len - pos).min(65536);
                // SAFETY: private endpoint, bounded initialized request and exclusive destination slice.
                if unsafe { libc::write(0, request.as_ptr().cast(), 5) } != 5 {
                    return Err("code chunk request".into());
                }
                // SAFETY: exact writable subslice for one controller-validated chunk.
                if unsafe { libc::read(0, bytes[pos..pos + size].as_mut_ptr().cast(), size) }
                    != size as isize
                {
                    return Err("code chunk length".into());
                }
                pos += size;
            }
            n = len as isize;
        }
        let len = if next == Stage::Identity {
            if n as usize != IDENTITY_BYTES || !bytes.starts_with(b"ID1\0") {
                return Err("invalid virtual identity packet".into());
            }
            IDENTITY_BYTES
        } else if n == 1 && bytes[0] == 0 {
            0
        } else {
            n as usize
        };
        bytes.truncate(len);
        bytes.resize(len.next_multiple_of(4), 0);
        self.packet = Some(bytes);
        self.stage = next;
        out.copy_from_slice(&(len as u32).to_le_bytes());
        Ok(())
    }

    pub fn read(&mut self, out: &mut [u8]) -> Result<()> {
        if !matches!(self.stage, Stage::Identity | Stage::Sample | Stage::Profile)
            || out.is_empty()
            || out.len() > 4096
            || !out.len().is_multiple_of(4)
        {
            return Err("invalid intake width".into());
        }
        let end = self.cursor + out.len();
        let data = self
            .packet
            .as_mut()
            .and_then(|p| p.get_mut(self.cursor..end))
            .ok_or("single pass intake failed bounds check")?;
        out.copy_from_slice(data);
        self.cursor = end;
        Ok(())
    }

    // The guest echoes each received identity, /sample, or profile word-for-word before use.
    pub fn confirm(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() || data.len() > 4096 || !data.len().is_multiple_of(4) {
            return Err("invalid echo width".into());
        }
        if let Some(length) = self.result_len {
            return self.append_result(data, length);
        }
        if !matches!(self.stage, Stage::Identity | Stage::Sample | Stage::Profile) {
            return Err("unexpected echo stage".into());
        }
        let end = self.verified + data.len();
        let expected = self
            .packet
            .as_mut()
            .filter(|p| p.len() == self.cursor)
            .and_then(|p| p.get_mut(self.verified..end))
            .ok_or("unexpected file echo")?;
        if expected != data {
            return Err("guest transfer mismatch".into());
        }
        host_security::zeroize_slice(expected);
        self.verified = end;
        Ok(())
    }

    pub fn begin_result(&mut self, data: &[u8]) -> Result<()> {
        let n = u32::from_le_bytes(data.try_into().map_err(|_| "invalid result size")?) as usize;
        if self.stage != Stage::Profile
            || self.verified == 0
            || !self.echoed()
            || self.result_len.is_some()
            || !(8..=self.mode.result_max()).contains(&n)
        {
            return Err("unexpected app result".into());
        }
        self.stage = Stage::Result;
        self.result_len = Some(n);
        self.cursor = 0;
        self.packet.as_mut().ok_or("missing profile")?.resize(
            if self.mode == Mode::Download {
                12 + n.min(CHUNK)
            } else {
                n.next_multiple_of(4)
            },
            0,
        );
        Ok(())
    }

    // Reuse the profile allocation. A guest I/O write can cross a WOUT boundary
    // and the final word can contain up to three padding bytes.
    fn stream_download(
        &mut self,
        data: &[u8],
        length: usize,
        mut send: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let end = self.cursor + data.len();
        if end > length.next_multiple_of(4) {
            return Err("oversize download result".into());
        }
        let buf = self.packet.as_mut().ok_or("missing result buffer")?;
        let mut input = &data[..data.len().min(length - self.cursor)];
        while !input.is_empty() {
            let used = self.cursor % CHUNK;
            let n = input.len().min(CHUNK - used);
            buf[12 + used..12 + used + n].copy_from_slice(&input[..n]);
            self.cursor += n;
            input = &input[n..];
            if self.cursor == length || used + n == CHUNK {
                let offset = self.cursor - used - n;
                if offset == 0 && &buf[12..16] != b"OUT1" {
                    return Err("download result header".into());
                }
                buf[..4].copy_from_slice(b"WOUT");
                buf[4..8].copy_from_slice(&(length as u32).to_le_bytes());
                buf[8..12].copy_from_slice(&(offset as u32).to_le_bytes());
                let packet = &mut buf[..12 + used + n];
                let result = send(packet);
                host_security::zeroize_slice(packet);
                result?;
            }
        }
        if self.cursor == length {
            self.stage = Stage::Done;
        }
        Ok(())
    }

    fn append_result(&mut self, data: &[u8], length: usize) -> Result<()> {
        if self.stage != Stage::Result {
            return Err("unexpected app result payload".into());
        }
        if self.mode == Mode::Download {
            return self.stream_download(data, length, send_result_chunk);
        }
        let end = self.cursor + data.len();
        let buf = self.packet.as_mut().ok_or("missing result buffer")?;
        buf.get_mut(self.cursor..end)
            .ok_or("oversize result")?
            .copy_from_slice(data);
        self.cursor = end;
        if end == buf.len() {
            if self.mode.is_chunked() {
                if !buf.starts_with(b"OUT1") {
                    return Err("wine result header".into());
                }
                let mut msg = vec![0u8; 65548];
                msg[..4].copy_from_slice(b"WOUT");
                msg[4..8].copy_from_slice(&(length as u32).to_le_bytes());
                for (i, chunk) in buf[..length].chunks(65536).enumerate() {
                    msg[8..12].copy_from_slice(&((i * 65536) as u32).to_le_bytes());
                    msg[12..12 + chunk.len()].copy_from_slice(chunk);
                    let n = 12 + chunk.len();
                    send_result_chunk(&msg[..n])?;
                }
                host_security::zeroize_slice(&mut msg);
                host_security::zeroize_slice(buf);
                self.stage = Stage::Done;
                return Ok(());
            }
            let mut ack = [0u8; 2];
            if !buf.starts_with(b"OUT1")
                // SAFETY: the initialized result buffer has at least length bytes.
                || unsafe { libc::write(0, buf.as_ptr().cast(), length) } != length as isize
                // SAFETY: ack is writable for two bytes on the worker endpoint.
                || unsafe { libc::read(0, ack.as_mut_ptr().cast(), 2) } != 1
                || ack[0] != b'K'
            {
                return Err("app transfer failed".into());
            }
            host_security::zeroize_slice(buf);
            self.stage = Stage::Done;
        }
        Ok(())
    }

    pub fn complete(&self) -> bool {
        match self.stage {
            Stage::Done => true,
            Stage::Sample | Stage::Profile => self.echoed() && self.verified == 0,
            _ => false,
        }
    }

    fn echoed(&self) -> bool {
        self.packet
            .as_ref()
            .is_some_and(|p| self.verified == p.len())
    }
}

fn send_result_chunk(msg: &[u8]) -> Result<()> {
    let mut ack = [0u8; 2];
    // SAFETY: fixed connected endpoint, live bounded input and writable two-byte ack.
    if unsafe { libc::write(0,msg.as_ptr().cast(),msg.len()) } != msg.len() as isize
        // SAFETY: the acknowledgement buffer is live for two bytes.
        || unsafe { libc::read(0,ack.as_mut_ptr().cast(),2) } != 1 || ack[0]!=b'K'
    {
        return Err("result chunk failed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_words_cross_chunk_boundary_without_forwarding_padding() {
        for length in [41usize, CHUNK - 1, CHUNK, CHUNK + 1, DOWNLOAD_RESULT_MAX] {
            let mut s = Intake::new(Mode::Download);
            s.stage = Stage::Profile;
            s.packet = Some(vec![0; 8]);
            s.verified = 8;
            s.begin_result(&(length as u32).to_le_bytes()).unwrap();
            assert!(s.packet.as_ref().unwrap().len() <= 12 + CHUNK);
            let mut data = vec![17; length.next_multiple_of(4)];
            data[..4].copy_from_slice(b"OUT1");
            data[length..].fill(255);
            let mut sent = 0usize;
            for word in data.chunks(4000) {
                s.stream_download(word, length, |msg| {
                    assert_eq!(&msg[..4], b"WOUT");
                    assert_eq!(&msg[4..8], &(length as u32).to_le_bytes());
                    assert_eq!(&msg[8..12], &(sent as u32).to_le_bytes());
                    let end = (sent + CHUNK).min(length);
                    assert_eq!(&msg[12..], &data[sent..end]);
                    sent = end;
                    Ok(())
                })
                .unwrap();
            }
            assert_eq!(sent, length);
            assert!(s.complete());
        }
    }

    #[test]
    fn identity_must_precede_sample_and_complete_requires_echo() {
        let mut s = Intake::default();
        assert!(!s.complete());
        assert!(s.read(&mut [0; 4]).is_err());
        s.stage = Stage::Identity;
        s.packet = Some(vec![1; IDENTITY_BYTES]);
        let mut buf = [0; IDENTITY_BYTES];
        s.read(&mut buf).unwrap();
        assert!(!s.complete());
        s.confirm(&buf).unwrap();
        assert!(s.echoed());
        assert!(!s.complete()); // Must still advance through Sample stage.
        s.stage = Stage::Sample;
        s.packet = Some(Vec::new());
        s.cursor = 0;
        s.verified = 0;
        assert!(s.complete());
    }

    #[test]
    fn app_result_is_single_use_and_requires_profile_echo() {
        let mut s = Intake {
            packet: Some(vec![0; 8]),
            verified: 8,
            stage: Stage::Sample,
            ..Default::default()
        };
        assert!(s.begin_result(&8u32.to_le_bytes()).is_err());
        s.stage = Stage::Profile;
        for n in [0u32, 7, 139273, u32::MAX] {
            assert!(s.begin_result(&n.to_le_bytes()).is_err());
        }
        s.begin_result(&9u32.to_le_bytes()).unwrap();
        assert!(s.begin_result(&9u32.to_le_bytes()).is_err());
        assert!(s.read(&mut [0; 4]).is_err());
        s.confirm(b"OUT1").unwrap();
        assert!(s.confirm(&[0; 12]).is_err());
        assert!(!s.complete());
    }

    #[test]
    fn reads_consume_exact_bounded_words() {
        let mut s = Intake::default();
        assert!(s.read(&mut [0; 4]).is_err());
        s.stage = Stage::Sample;
        s.packet = Some(vec![1, 2, 3, 4]);
        for n in [0, 1, 2, 3, 5, 8, 4097] {
            assert!(s.read(&mut vec![0; n]).is_err());
        }
        let mut word = [0; 4];
        s.read(&mut word).unwrap();
        assert_eq!(word, [1, 2, 3, 4]);
        assert!(s.read(&mut word).is_err());
        assert!(s.start(&mut word).is_err());
        assert!(!s.complete());
        assert!(s.confirm(&[0; 4]).is_err());
        s.confirm(&word).unwrap();
        assert!(s.echoed());
        assert!(!s.complete());
        assert!(s.confirm(&word).is_err());
    }

    #[test]
    fn wow_mode_bounds_are_distinct_from_wine_and_standard() {
        let mut wine = Intake {
            mode: Mode::Wine,
            packet: Some(vec![0; 8]),
            verified: 8,
            stage: Stage::Profile,
            ..Default::default()
        };
        assert!(
            wine.begin_result(&((WINE_RESULT_MAX + 1) as u32).to_le_bytes())
                .is_err()
        );
        let mut wow = Intake {
            mode: Mode::Wow,
            packet: Some(vec![0; 8]),
            verified: 8,
            stage: Stage::Profile,
            ..Default::default()
        };
        assert!(
            wow.begin_result(&((WOW_RESULT_MAX + 1) as u32).to_le_bytes())
                .is_err()
        );
        wow.begin_result(&((WINE_RESULT_MAX + 1) as u32).to_le_bytes())
            .unwrap();
    }
}
