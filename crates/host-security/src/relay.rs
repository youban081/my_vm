//! Forward bounded WireGuard packets between two connected UDP sockets.
//! No configuration, arbitrary destinations, filesystem or key access.
use crate::Result;
use std::net::UdpSocket;
use std::os::fd::AsFd;

pub fn relay() -> Result<()> {
    crate::no_dumps()?;
    for fd in [std::io::stdin().as_fd(), std::io::stdout().as_fd()] {
        let sock = UdpSocket::from(fd.try_clone_to_owned().map_err(|_| "relay descriptor")?);
        let mut kind = 0i32;
        let mut len = size_of::<i32>() as libc::socklen_t;
        use std::os::fd::AsRawFd;
        // SAFETY: both pointers refer to writable values with the indicated size.
        if unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut kind as *mut i32).cast(),
                &mut len,
            )
        } != 0
            || kind != libc::SOCK_DGRAM
        {
            return Err("UDP required".into());
        }
        let peer = sock.peer_addr().map_err(|_| "connected UDP required")?;
        if !peer.is_ipv4()
            || (fd.as_raw_fd() == 1 && (!peer.ip().is_loopback() || peer.port() != 41820))
        {
            return Err("invalid relay peer".into());
        }
    }
    // SAFETY: fixed process lifetime and parent-death signal, no pointer arguments.
    unsafe {
        libc::alarm(45);
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
            return Err("relay lifetime".into());
        }
    }
    crate::filter::lock_relay()?;
    let mut fds = [0, 1].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    let mut packet = [0u8; 2049];
    for _ in 0..4096 {
        // SAFETY: exactly two initialized poll entries.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, 15000) } <= 0 {
            break;
        }
        for fd in &fds {
            if fd.revents == 0 {
                continue;
            }
            if fd.revents != libc::POLLIN {
                return Err("relay disconnected".into());
            }
            // SAFETY: fixed datagram buffer has one extra byte to reject truncation.
            let n = unsafe { libc::read(fd.fd, packet.as_mut_ptr().cast(), packet.len()) };
            if !(32..=2048).contains(&n) || !matches!(&packet[..4], [1..=4, 0, 0, 0]) {
                continue;
            }
            // SAFETY: write only bytes initialized by the read to the other connected socket.
            if unsafe { libc::write(1 - fd.fd, packet.as_ptr().cast(), n as usize) } != n {
                return Err("relay send failed".into());
            }
        }
    }
    Ok(())
}
