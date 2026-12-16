//! Fixed-size guest PIO display. A read commits exactly one frame and
//! blocks the stopped vCPU until the controller supplies one input report.
use super::Result;
pub const VIDEO: u16 = 0x510;
pub const INPUT: u16 = 0x514;
#[cfg(test)]
const FRAME: usize = 160 * 96;

pub struct Display {
    packet: Vec<u8>,
    frame: usize,
}
impl Display {
    #[cfg(test)]
    pub fn new() -> Self {
        Self::with_frame(FRAME)
    }
    pub fn with_frame(frame: usize) -> Self {
        let mut packet = Vec::with_capacity(frame + 1);
        packet.push(b'F');
        Self { packet, frame }
    }

    pub fn append(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty()
            || !data.len().is_multiple_of(4)
            || data.len() > 4096
            || self.packet.len() + data.len() > self.frame + 1
        {
            return Err("invalid pixel chunk".into());
        }
        self.packet.extend_from_slice(data);
        Ok(())
    }

    pub fn exchange(&mut self, data: &mut [u8]) -> Result<()> {
        if data.len() != 4 || self.packet.len() != self.frame + 1 {
            return Err("incomplete display transaction".into());
        }
        let n = self.packet.len();
        // SAFETY: connected worker FD and initialized, bounded packet.
        if unsafe { libc::write(0, self.packet.as_ptr().cast(), n) } != n as isize {
            return Err("frame transport failed".into());
        }
        self.packet.truncate(1);
        let mut reply = [0u8; 5];
        // SAFETY: one spare byte rejects overlong datagrams.
        if unsafe { libc::read(0, reply.as_mut_ptr().cast(), reply.len()) } != 4 {
            return Err("invalid input reply".into());
        }
        data.copy_from_slice(&reply[..4]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_oversized_and_misaligned_frames_are_rejected() {
        let mut d = Display::new();
        for size in [0, 1, 2, 3, 4097, 8192] {
            assert!(d.append(&vec![0; size]).is_err());
        }
        assert!(d.exchange(&mut [0; 4]).is_err());
        for _ in 0..15 {
            d.append(&[0; 1024]).unwrap();
        }
        assert!(d.append(&[0; 4]).is_err());
        assert!(d.exchange(&mut [0; 8]).is_err());
    }
}
