//! The launcher receives only a bounded, raw pixel array. The worker
//! receives a four-byte report, never the launcher's socket.
use super::*;
use std::os::unix::net::UnixDatagram;

pub const PIXELS: usize = 160 * 96;
const LIMIT: u32 = 2048;
const DONE: [u8; 4] = [3, 0, 0, 0];

pub struct Console {
    live: bool,
    start: Instant,
    waiting: bool,
    done: bool,
    pub frames: u32,
}

fn validate(bytes: &[u8]) -> Result<[u8; 4]> {
    match bytes {
        [1, 0..=159, 0..=95, 0] | [2, 1..=6, 0, 0] | [3, 0, 0, 0] => {
            bytes.try_into().map_err(|_| "invalid input length".into())
        }
        _ => Err("invalid display input".into()),
    }
}

pub(super) fn require_local_socket() -> Result<()> {
    for (option, expected) in [
        (libc::SO_DOMAIN, libc::AF_UNIX),
        (libc::SO_TYPE, libc::SOCK_SEQPACKET),
    ] {
        let mut value = 0i32;
        let mut len = size_of::<i32>() as libc::socklen_t;
        // SAFETY: both arguments are writable and sized for one integer.
        if unsafe {
            libc::getsockopt(
                0,
                libc::SOL_SOCKET,
                option,
                (&mut value as *mut i32).cast(),
                &mut len,
            )
        } != 0
            || value != expected
        {
            return Err("local display socket required".into());
        }
    }
    Ok(())
}

impl Console {
    pub fn new(live: bool) -> Result<Self> {
        if live {
            require_local_socket()?;
        }
        Ok(Self {
            live,
            start: Instant::now(),
            waiting: false,
            done: false,
            frames: 0,
        })
    }
    fn reply(&mut self, socket: &UnixDatagram, report: [u8; 4]) -> Result<()> {
        socket.send(&report).map_err(|e| e.to_string())?;
        self.waiting = false;
        self.done = report == DONE;
        Ok(())
    }
    pub fn frame(&mut self, socket: &UnixDatagram, pixels: &[u8]) -> Result<()> {
        if pixels.len() != PIXELS || self.waiting || self.done || self.frames >= LIMIT {
            return Err("invalid frame or budget".into());
        }
        self.frames += 1;
        // A scripted right arrow followed by a click exercises both evdev
        // paths even without a GUI. Check cursor displacement and star pixels.
        match self.frames {
            1 if pixels[48 * 160 + 76] == 255 && pixels[48 * 160 + 90] != 255 => {
                return self.reply(socket, [2, 2, 0, 0]);
            }
            2 if pixels[48 * 160 + 76] != 255 && pixels[48 * 160 + 90] == 255 => {
                return self.reply(socket, [1, 36, 43, 0]);
            }
            3 if pixels[43 * 160 + 36] == 255
                && pixels[43 * 160 + 37] == 253
                && pixels[43 * 160 + 42] == 255 => {}
            1..=3 => return Err("unexpected display feedback".into()),
            _ => (),
        }
        if !self.live || self.frames == LIMIT || self.start.elapsed() >= Duration::from_secs(45) {
            return self.reply(socket, DONE);
        }
        // SAFETY: readable frame, fixed local socket, no blocking or SIGPIPE.
        if unsafe {
            libc::send(
                0,
                pixels.as_ptr().cast(),
                pixels.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        } != PIXELS as isize
        {
            return Err("display disconnected or stalled".into());
        }
        self.waiting = true;
        Ok(())
    }
    pub fn poll(&mut self, socket: &UnixDatagram) -> Result<bool> {
        if !self.live || self.done {
            return Ok(false);
        }
        let mut packet = [0u8; 5];
        let flags = libc::MSG_DONTWAIT | if self.waiting { 0 } else { libc::MSG_PEEK };
        // SAFETY: five writable bytes allow detection of oversized packets.
        let n = unsafe { libc::recv(0, packet.as_mut_ptr().cast(), packet.len(), flags) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::WouldBlock {
                return Err("display input failed".into());
            }
            if self.waiting && self.start.elapsed() >= Duration::from_secs(45) {
                self.reply(socket, DONE)?;
            }
        } else if n == 0 || (n == 1 && packet[0] == b'!') {
            return Err("analysis cancelled".into());
        } else {
            let report = validate(&packet[..n as usize])?;
            if self.waiting {
                self.reply(socket, report)?;
            }
        }
        Ok(self.waiting)
    }
    pub fn waiting(&self) -> bool {
        self.waiting
    }
    pub fn verify(&self) -> Result<()> {
        if !self.done || self.frames < 3 {
            return Err("display sequence incomplete".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_bounded_reports_are_accepted() {
        for i in 0..=255 {
            assert_eq!(validate(&[1, i, 95, 0]).is_ok(), i < 160);
            assert_eq!(validate(&[1, 159, i, 0]).is_ok(), i < 96);
            assert_eq!(validate(&[2, i, 0, 0]).is_ok(), (1..=6).contains(&i));
            assert_eq!(validate(&[i, 0, 0, 0]).is_ok(), matches!(i, 1 | 3));
        }
        for data in [
            &[1, 0, 0][..],
            &[1, 0, 0, 1],
            &[2, 1, 1, 0],
            &[3, 0, 0, 0, 0],
        ] {
            assert!(validate(data).is_err());
        }
    }
    #[test]
    fn blank_short_or_replayed_frame_is_not_evidence() {
        let (socket, _peer) = UnixDatagram::pair().unwrap();
        let mut pixels = vec![0; PIXELS];
        for size in [0, PIXELS - 1, PIXELS, PIXELS + 1] {
            assert!(
                Console::new(false)
                    .unwrap()
                    .frame(&socket, &vec![0; size])
                    .is_err()
            );
        }
        let mut c = Console::new(false).unwrap();
        pixels[48 * 160 + 76] = 255;
        c.frame(&socket, &pixels).unwrap();
        assert!(c.frame(&socket, &pixels).is_err());
        assert!(c.verify().is_err());
    }
}

// GUI pixels never enter X11 or a window server on the host.
pub struct GuiConsole {
    waiting: bool,
    frames: u32,
    start: Instant,
}
impl GuiConsole {
    pub fn new() -> Self {
        Self {
            waiting: false,
            frames: 0,
            start: Instant::now(),
        }
    }
    pub fn frame(&mut self, _socket: &UnixDatagram, pixels: &[u8]) -> Result<()> {
        if pixels.len() != 480 * 320 || self.waiting || self.frames >= 18000 {
            return Err("GUI frame quota".into());
        }
        // SAFETY: fixed-size initialized pixels on the inherited local launcher socket.
        if unsafe {
            libc::send(
                0,
                pixels.as_ptr().cast(),
                pixels.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        } != pixels.len() as isize
        {
            return Err("GUI display disconnected".into());
        }
        self.frames += 1;
        self.waiting = true;
        Ok(())
    }
    pub fn poll(&mut self, socket: &UnixDatagram) -> Result<bool> {
        let mut p = [0u8; 5];
        // SAFETY: bounded receive, spare byte detects oversized reports.
        let n = unsafe {
            libc::recv(
                0,
                p.as_mut_ptr().cast(),
                5,
                libc::MSG_DONTWAIT | if self.waiting { 0 } else { libc::MSG_PEEK },
            )
        };
        if n < 0 {
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::WouldBlock {
                return Err("GUI input failed".into());
            }
        } else if n == 0 || (n == 1 && p[0] == b'!') {
            return Err("analysis cancelled".into());
        } else if self.waiting {
            if n != 4 {
                return Err("GUI report length".into());
            }
            validate_gui(u32::from_le_bytes(
                p[..4].try_into().map_err(|_| "GUI input")?,
            ))?;
            socket.send(&p[..4]).map_err(|e| e.to_string())?;
            self.waiting = false;
        }
        if self.start.elapsed() > Duration::from_secs(600) {
            return Err("GUI time limit".into());
        }
        Ok(self.waiting)
    }
    pub fn waiting(&self) -> bool {
        self.waiting
    }
}
fn validate_gui(p: u32) -> Result<()> {
    let k = p & 255;
    let v = p >> 8;
    if p == 0
        || (matches!(k, 1 | 3 | 4 | 5) && (v & 511) < 480 && (v >> 9) < 320)
        || (k == 2
            && ((32..=126).contains(&v)
                || matches!(
                    v,
                    0xff08 | 0xff09 | 0xff0d | 0xff1b | 0xff50..=0xff57 | 0xffff
                )))
    {
        Ok(())
    } else {
        Err("GUI input range".into())
    }
}
#[cfg(test)]
mod gui_tests {
    use super::*;
    #[test]
    fn rejects_input_boundaries() {
        for p in [
            6,
            255,
            1 | (480 << 8),
            1 | (320 << 17),
            3 | (480 << 8),
            4 | (320 << 17),
            5 | (480 << 8),
            2 | (127 << 8),
            u32::MAX,
        ] {
            assert!(validate_gui(p).is_err());
        }
        for p in [
            0,
            1 | (479 << 8) | (319 << 17),
            3 | (10 << 8) | (20 << 17),
            4 | (100 << 8) | (50 << 17),
            5 | (479 << 8) | (319 << 17),
            2 | (0xff0d << 8),
        ] {
            assert!(validate_gui(p).is_ok());
        }
    }
}
