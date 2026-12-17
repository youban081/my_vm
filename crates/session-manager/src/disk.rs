//! Private one-request-at-a-time datagrams. Only the controller owns storage.
use super::*;
use host_security::LockedBytes;
use session_store::CowSession;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;

const TRANSIT_FD: i32 = 64;
const LIMIT: u32 = 256;
pub(super) struct Disk {
    socket: UnixDatagram,
    packet: LockedBytes,
    reads: u32,
    writes: u32,
    changed: u64,
    markers: u8,
    console: display::Console,
    identity: intake::Identity,
    identified: bool,
    sample: Option<intake::Sample>,
    netsim: Option<netsim::NetSimClient>,
    net_configured: bool,
    queried: bool,
    profiled: bool,
    code_cursor: usize,
    net_frames: u32,
    release_pending: bool,
    down_closed: bool,
    gui: Option<display::GuiConsole>,
}

pub(super) fn attach(cmd: &mut Command, mode: &str, parent: &Path, id: &str) -> Result<Disk> {
    let (socket, endpoint) = UnixDatagram::pair().map_err(|e| e.to_string())?;
    socket.set_nonblocking(true).map_err(|e| e.to_string())?;
    // SAFETY: only async-signal-safe FD operations after fork. The captured
    // endpoint stays live through exec. No file path or guest-provided FD.
    unsafe {
        cmd.pre_exec(move || {
            let fd = endpoint.as_raw_fd();
            let r = if fd == TRANSIT_FD {
                libc::fcntl(fd, libc::F_SETFD, 0)
            } else {
                libc::dup2(fd, TRANSIT_FD)
            };
            if r < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let (sample, identity) = if matches!(mode, "fetch-sim" | "fetch-vpn" | "fetch-url") {
        let (s, id) = intake::Sample::receive_fetch_demo(mode)?;
        (Some(s), id)
    } else if matches!(mode, "file" | "app" | "sim" | "gui" | "wine" | "wow") {
        let (s, id) = intake::Sample::receive(
            matches!(mode, "app" | "gui" | "wine" | "wow"),
            matches!(mode, "gui" | "wine" | "wow"),
            matches!(mode, "wine" | "wow"),
            mode == "wow",
        )?;
        (Some(s), id)
    } else {
        (None, intake::Identity::random()?)
    };
    let netsim = if matches!(mode, "sim" | "fetch-sim" | "fetch-vpn" | "fetch-url") {
        Some(netsim::NetSimClient::spawn(parent, id)?)
    } else {
        None
    };
    Ok(Disk {
        socket,
        packet: LockedBytes::new(if matches!(mode, "gui" | "wine" | "wow") {
            196608
        } else if mode == "app" {
            40969
        } else if mode == "fetch-url" {
            // OUT1 frame: body of up to 64 KiB + SHA-256 trailer (download image init).
            8 + 65536 + 32 + 32768 + 1
        } else {
            display::PIXELS + 2
        })?,
        console: display::Console::new(mode == "display")?,
        identity,
        identified: false,
        sample,
        netsim,
        net_configured: false,
        queried: false,
        profiled: false,
        code_cursor: 0,
        net_frames: 0,
        release_pending: matches!(mode, "fetch-vpn" | "fetch-url"),
        down_closed: false,
        gui: (matches!(mode, "gui" | "wine" | "wow")).then(display::GuiConsole::new),
        reads: 0,
        writes: 0,
        changed: 0,
        markers: 0,
    })
}

pub(super) fn worker_input() -> Result<Stdio> {
    // SAFETY: duplicate the inherited endpoint, checking the result before
    // taking ownership. The watchdog never accesses the storage directory.
    let fd = unsafe { libc::fcntl(TRANSIT_FD, libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        return Err("disk endpoint absent".into());
    }
    // SAFETY: a new unique descriptor returned by fcntl above.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: the reserved transit slot is used only for this exec handoff.
    unsafe {
        libc::close(TRANSIT_FD);
    }
    Ok(Stdio::from(owned))
}

fn request(bytes: &[u8]) -> Result<(u64, Option<&[u8]>)> {
    match bytes {
        [b'R', index @ 0..=63] => Ok((*index as u64, None)),
        [b'W', index @ 0..=63, data @ ..] if data.len() == BLOCK_SIZE => {
            Ok((*index as u64, Some(data)))
        }
        _ => Err("invalid disk datagram".into()),
    }
}
impl Disk {
    pub(super) fn wait(&self, status: i32) -> Result<()> {
        // Wake on the next disk request instead of sleeping per block. While
        // the guest is waiting for input, wake on the GUI socket instead.
        let mut fds = [
            status,
            if self.console.waiting() || self.gui.as_ref().is_some_and(display::GuiConsole::waiting)
            {
                0
            } else {
                self.socket.as_raw_fd()
            },
        ]
        .map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        // SAFETY: poll operates on two initialized live descriptors.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, 10) } < 0
            && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
        {
            return Err("device poll failed".into());
        }
        Ok(())
    }
    pub(super) fn grant(&self) -> Result<()> {
        self.send_grant(b'G')
    }

    pub(super) fn authorize_run(&self) -> Result<()> {
        self.send_grant(b'A')
    }

    fn send_grant(&self, byte: u8) -> Result<()> {
        if self.socket.send(&[byte]).map_err(|e| e.to_string())? != 1 {
            return Err("incomplete worker grant".into());
        }
        Ok(())
    }

    pub(super) fn poll(&mut self, store: &mut CowSession<'_>) -> Result<()> {
        if self.gui.is_none()
            && let Some(s) = &self.sample
        {
            s.check_cancel()?;
        }
        if let Some(g) = &mut self.gui
            && g.poll(&self.socket)?
        {
            return Ok(());
        }
        if self.console.poll(&self.socket)? {
            return Ok(());
        }
        let len = match self.socket.recv(self.packet.bytes_mut()) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
            Err(_) => return Err("disk transport failure".into()),
        };
        if &self.packet.bytes()[..len] == b"C"
            && !self.net_configured
            && let Some(sim) = &self.netsim
        {
            self.socket.send(sim.mac()).map_err(|e| e.to_string())?;
            self.net_configured = true;
            return Ok(());
        }
        if let [b'N', frame @ ..] = &self.packet.bytes()[..len] {
            let Some(sim) = self.netsim.as_ref().filter(|_| self.net_configured) else {
                return Err("network frame rejected in offline mode".into());
            };
            // The download VM carries one TLS session as opaque ciphertext; it needs more frames.
            let quota = if sim.streaming() || self.release_pending {
                4096
            } else {
                256
            };
            if self.net_frames >= quota {
                return Err("network frame quota exceeded".into());
            }
            self.net_frames += 1;
            if self.release_pending && frame.ends_with(netsim::TARGET_GET) {
                self.release_pending = false;
                let mut target = intake::request_target()?;
                let status = sim.provide_target(&target);
                target.fill(0);
                status?;
            }
            let (reply, mut status) = sim.exchange_stream(frame)?;
            // Ciphertext only: the controller never parses it, it just moves bytes between
            // the mock network process and the gateway, one bounded chunk per guest frame.
            if !status.upstream.is_empty() {
                let open = intake::send_upstream(&status.upstream)?;
                status.upstream.fill(0);
                status.upstream.clear();
                if !open && !self.down_closed {
                    status = sim.close_down()?;
                    self.down_closed = true;
                }
            }
            if status.room && !self.down_closed {
                status = match intake::poll_down()? {
                    Some(mut data) if !data.is_empty() => {
                        let s = sim.push_down(&data);
                        data.fill(0);
                        s?
                    }
                    Some(_) => status,
                    None => {
                        self.down_closed = true;
                        sim.close_down()?
                    }
                };
            }
            if !status.upstream.is_empty() {
                return Err("unexpected upstream after control".into());
            }
            self.socket.send(&reply).map_err(|e| e.to_string())?;
            self.packet.wipe();
            return Ok(());
        }
        if &self.packet.bytes()[..len] == b"I" && !self.identified && !self.queried {
            self.socket
                .send(self.identity.packet())
                .map_err(|e| e.to_string())?;
            self.identified = true;
            return Ok(());
        }
        if &self.packet.bytes()[..len] == b"S" && self.identified && !self.queried {
            let data = self.sample.as_ref().map_or(&[0][..], intake::Sample::data);
            if self.gui.is_some() && data.len() > 196608 {
                let mut h = b"BIN1".to_vec();
                h.extend_from_slice(&(data.len() as u32).to_le_bytes());
                self.socket.send(&h).map_err(|e| e.to_string())?;
            } else {
                self.socket.send(data).map_err(|e| e.to_string())?;
            }
            self.queried = true;
            return Ok(());
        }
        let packet = &self.packet.bytes()[..len];
        if let [b'C', offset @ ..] = packet {
            if self.gui.is_none() || !self.queried || self.profiled || offset.len() != 4 {
                return Err("unexpected code chunk".into());
            }
            let pos = u32::from_le_bytes(offset.try_into().map_err(|_| "code cursor")?) as usize;
            let data = self.sample.as_ref().ok_or("missing GUI code")?.data();
            if pos != self.code_cursor || pos >= data.len() || data.len() <= 196608 {
                return Err("GUI code replay".into());
            }
            let end = (pos + 65536).min(data.len());
            self.socket
                .send(&data[pos..end])
                .map_err(|e| e.to_string())?;
            self.code_cursor = end;
            return Ok(());
        }
        if packet == b"P" && self.queried && !self.profiled {
            let sample = self.sample.as_mut().ok_or("unexpected profile request")?;
            if self.gui.is_some()
                && sample.data().len() > 196608
                && self.code_cursor != sample.data().len()
            {
                return Err("incomplete GUI code transfer".into());
            }
            self.socket
                .send(sample.profile())
                .map_err(|e| e.to_string())?;
            self.profiled = true;
            return Ok(());
        }
        if packet.starts_with(b"WOUT") && self.profiled {
            self.sample
                .as_mut()
                .ok_or("missing wine sample")?
                .wine_result(packet)?;
            self.socket.send(b"K").map_err(|e| e.to_string())?;
            self.packet.wipe();
            return Ok(());
        }
        if packet.starts_with(b"OUT1") && self.profiled {
            self.sample
                .as_mut()
                .ok_or("unexpected app result")?
                .result(packet)?;
            self.socket.send(b"K").map_err(|e| e.to_string())?;
            self.packet.wipe();
            return Ok(());
        }
        if let [b'F', pixels @ ..] = &self.packet.bytes()[..len] {
            if let Some(g) = &mut self.gui {
                g.frame(&self.socket, pixels)?;
                self.packet.wipe();
                return Ok(());
            }
            if self.sample.is_some() {
                return Err("display unavailable during file analysis".into());
            }
            self.console.frame(&self.socket, pixels)?;
            self.packet.wipe();
            return Ok(());
        }
        if self.reads + self.writes >= LIMIT {
            return Err("disk request quota".into());
        }
        let (index, payload) = request(&self.packet.bytes()[..len])?;
        if let Some(data) = payload {
            store.write_block(index, data)?;
            let verified = store.read_block(index)?;
            if verified.bytes() != data {
                return Err("encrypted readback mismatch".into());
            }
            for (i, marker) in [
                b"alphabeta".as_slice(),
                b"pristine-private",
                b"session-only",
            ]
            .iter()
            .enumerate()
            {
                if verified.bytes().starts_with(marker) {
                    self.markers |= 1 << i;
                }
            }
            self.changed |= 1u64 << index;
            self.writes += 1;
            self.socket.send(b"K").map_err(|e| e.to_string())?;
        } else {
            let data = store.read_block(index)?;
            self.reads += 1;
            self.socket.send(data.bytes()).map_err(|e| e.to_string())?;
        }
        self.packet.wipe();
        Ok(())
    }
    pub(super) fn into_sample(self) -> Option<intake::Sample> {
        self.sample
    }

    pub(super) fn verify(&mut self, store: &mut CowSession<'_>, mode: &str) -> Result<()> {
        if self.sample.is_none() {
            self.console.verify()?;
        }
        if !self.identified
            || !self.queried
            || self.reads < 3
            || self.changed.count_ones() < 2
            || (self.sample.is_none() && self.markers != 7)
            || (self.netsim.is_some() && !self.net_configured)
        {
            return Err("disk read/write/readback not confirmed".into());
        }
        for index in 0..session_store::BASE_BLOCKS {
            if self.changed & (1u64 << index) != 0 {
                store.read_block(index as u64)?;
            }
        }
        if let Some(sim) = self.netsim.take() {
            let stats = sim.finish()?;
            if matches!(mode, "fetch-sim" | "fetch-vpn" | "fetch-url")
                && (stats.dns == 0 || stats.http != 1 || stats.flood)
            {
                return Err("mock download traffic mismatch".into());
            }
            println!(
                "NETSIM verified: tx={} rx={} dns={} http={} icmp={} arp={} blocked_ext={} blocked_v6={} dropped={} flood={} peak_bytes={}",
                stats.tx,
                stats.rx,
                stats.dns,
                stats.http,
                stats.icmp,
                stats.arp,
                stats.blocked_ext,
                stats.blocked_v6,
                stats.dropped,
                u8::from(stats.flood),
                stats.peak_bytes
            );
        }
        if let Some(s) = &self.sample {
            if !self.profiled {
                return Err("missing profile query".into());
            }
            if matches!(mode, "fetch-vpn" | "fetch-url") && self.release_pending {
                return Err("download was not requested".into());
            }
            if mode == "fetch-vpn" {
                s.verify_receipt()?;
            } else if mode == "fetch-url" {
                s.check_url_download()?;
            } else if mode == "fetch-sim" {
                s.check_fetch_demo()?;
            } else {
                s.send_result()?;
            }
            s.report_input();
            println!(
                "FILE disk: reads={} writes={} blocks={} id=1",
                self.reads,
                self.writes,
                self.changed.count_ones()
            );
            return Ok(());
        }
        println!(
            "DISK verified: reads={} writes={} blocks={} probe=1 frames={} id=1",
            self.reads,
            self.writes,
            self.changed.count_ones(),
            self.console.frames
        );
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn storage_messages_have_exact_sizes_and_bounded_indices() {
        for i in 0..=255 {
            assert_eq!(request(&[b'R', i]).is_ok(), i < 64);
        }
        let mut data = vec![0; BLOCK_SIZE + 3];
        data[0] = b'W';
        for len in 0..=data.len() {
            assert_eq!(request(&data[..len]).is_ok(), len == BLOCK_SIZE + 2);
        }
        assert!(request(b"R\x00x").is_err());
        assert!(request(b"D\x00").is_err());
    }
}
