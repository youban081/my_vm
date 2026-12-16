//! Dedicated egress gateway for opt-in vault apps (__secure-egress-v1).
//! Enforces: pre-flight exit-IP != host-IP verification, RFC1918/loopback/metadata/IPv6
//! firewall, DNS rebinding protection, zero host-socket fallback (seccomp), and active kill-switch.
use super::netsim::{
    GW_MAC, MAX_ETH, MAX_REPLY_BATCH, MIN_ETH, build_eth, build_ipv4, build_tcp_segment,
    encode_batch, ip_checksum, l4_checksum, parse_mac_hex, pick_virtual_mac,
};
use super::*;
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::process::Child;

const TUNNEL_TRANSIT_FD: i32 = 65;
const TUNNEL_FD: i32 = 3;
const MAX_TX_FRAMES: u32 = 256;
const MAX_TX_BYTES: u32 = 262_144;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressPolicy {
    pub approved_exit_ip: [u8; 4],
    pub host_observed_ip: [u8; 4],
    pub allowed_dst_ip: [u8; 4],
    pub allowed_dst_port: u16,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EgressStats {
    pub tx: u32,
    pub rx: u32,
    pub dns: u32,
    pub tcp: u32,
    pub blocked_private: u32,
    pub blocked_policy: u32,
    pub blocked_v6: u32,
    pub dropped: u32,
    pub killed: bool,
    pub peak_bytes: u64,
}

/// Returns true if `ip` belongs to any forbidden local/private/metadata/multicast/host range.
pub fn is_forbidden_ipv4(ip: [u8; 4], host_ip: [u8; 4]) -> bool {
    ip == host_ip
        || ip[0] == 0
        || ip[0] == 10
        || ip[0] == 127
        || (ip[0] == 100 && (ip[1] & 0xc0) == 64)
        || (ip[0] == 169 && ip[1] == 254)
        || (ip[0] == 172 && (ip[1] & 0xf0) == 16)
        || (ip[0] == 192 && ip[1] == 168)
        || (ip[0] == 198 && (ip[1] == 18 || ip[1] == 19))
        || ip[0] >= 224
}

impl EgressPolicy {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != 20 || &raw[..4] != b"EGR1" {
            return Err("invalid EGR1 policy packet".into());
        }
        let approved_exit_ip: [u8; 4] = raw[4..8].try_into().unwrap();
        let host_observed_ip: [u8; 4] = raw[8..12].try_into().unwrap();
        let allowed_dst_ip: [u8; 4] = raw[12..16].try_into().unwrap();
        let allowed_dst_port = u16::from_le_bytes([raw[16], raw[17]]);
        let flags = u16::from_le_bytes([raw[18], raw[19]]);
        if flags != 0 || allowed_dst_port == 0 {
            return Err("invalid EGR1 policy flags or port".into());
        }
        if approved_exit_ip == host_observed_ip {
            return Err("egress exit IP must differ from host IP".into());
        }
        if is_forbidden_ipv4(approved_exit_ip, host_observed_ip)
            || is_forbidden_ipv4(allowed_dst_ip, host_observed_ip)
        {
            return Err("egress policy targets forbidden private/host range".into());
        }
        Ok(Self {
            approved_exit_ip,
            host_observed_ip,
            allowed_dst_ip,
            allowed_dst_port,
        })
    }

    fn encode_arg(&self, mac: &[u8; 6]) -> String {
        let mut out = String::with_capacity(48);
        for b in mac {
            out.push_str(&format!("{b:02x}"));
        }
        for b in self.approved_exit_ip {
            out.push_str(&format!("{b:02x}"));
        }
        for b in self.host_observed_ip {
            out.push_str(&format!("{b:02x}"));
        }
        for b in self.allowed_dst_ip {
            out.push_str(&format!("{b:02x}"));
        }
        for b in self.allowed_dst_port.to_be_bytes() {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    fn decode_arg(hex: &str) -> Result<([u8; 6], Self)> {
        if hex.len() != 40 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid egress arg".into());
        }
        let mac = parse_mac_hex(&hex[..12])?;
        let mut bytes = [0u8; 14];
        for (i, b) in bytes.iter_mut().enumerate() {
            let off = 12 + i * 2;
            *b = u8::from_str_radix(&hex[off..off + 2], 16).map_err(|_| "bad egress hex")?;
        }
        let mut raw = [0u8; 20];
        raw[..4].copy_from_slice(b"EGR1");
        raw[4..16].copy_from_slice(&bytes[..12]);
        let port = u16::from_be_bytes([bytes[12], bytes[13]]);
        raw[16..18].copy_from_slice(&port.to_le_bytes());
        Ok((mac, Self::parse(&raw)?))
    }
}

/// Receive EGR1 policy packet + attached pre-connected tunnel FD via SCM_RIGHTS on launcher FD 0.
pub(super) fn receive_policy_and_tunnel() -> Result<(EgressPolicy, OwnedFd)> {
    let mut pfd = libc::pollfd {
        fd: 0,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: pfd is initialized for a single poll entry.
    if unsafe { libc::poll(&mut pfd, 1, 2000) } != 1 {
        return Err("egress policy timeout".into());
    }
    let mut data = [0u8; 32];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    let mut cbuf = [0u8; 64];
    // SAFETY: zeroed msghdr is valid before initializing fields.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = cbuf.len();
    // SAFETY: msg references live buffers; MSG_CMSG_CLOEXEC protects the received FD.
    let n = unsafe { libc::recvmsg(0, &mut msg, libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT) };
    if n != 20 {
        return Err("invalid EGR1 policy receive length".into());
    }
    let mut received_fd: Option<i32> = None;
    // SAFETY: iterating control messages within the kernel-populated msg_controllen.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let mut fd = -1i32;
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    (&mut fd as *mut i32).cast::<u8>(),
                    std::mem::size_of::<i32>(),
                );
                if received_fd.is_some() {
                    if fd >= 0 {
                        libc::close(fd);
                    }
                    return Err("multiple tunnel FDs rejected".into());
                }
                received_fd = Some(fd);
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    let raw_fd = received_fd
        .filter(|&fd| fd >= 3)
        .ok_or("missing tunnel FD")?;
    // SAFETY: raw_fd was just received via SCM_RIGHTS and checked >= 3.
    let tunnel = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    // SAFETY: zeroed libc::stat buffer is populated by fstat below.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: tunnel is a live descriptor owned here.
    if unsafe { libc::fstat(tunnel.as_raw_fd(), &mut st) } != 0
        || (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK
    {
        return Err("tunnel FD must be a Unix socket".into());
    }
    let policy = EgressPolicy::parse(&data[..20])?;
    verify_tunnel_exit(tunnel.as_raw_fd(), &policy)?;
    Ok((policy, tunnel))
}

/// Pre-flight exit-IP gate: confirms tunnel's observed public/exit IP matches the approved
/// exit IP and differs from the host's observed IP BEFORE any VM starts.
fn verify_tunnel_exit(fd: i32, policy: &EgressPolicy) -> Result<()> {
    // SAFETY: 1-byte verify request on live tunnel socket.
    if unsafe { libc::send(fd, b"V".as_ptr().cast(), 1, libc::MSG_NOSIGNAL) } != 1 {
        return Err("egress pre-flight verify send failed".into());
    }
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: single initialized pollfd entry.
    if unsafe { libc::poll(&mut pfd, 1, 1000) } != 1 || (pfd.revents & libc::POLLIN) == 0 {
        return Err("egress pre-flight verify timeout or disconnect".into());
    }
    let mut reply = [0u8; 8];
    // SAFETY: reply is writable for 8 bytes.
    let n = unsafe {
        libc::recv(
            fd,
            reply.as_mut_ptr().cast(),
            reply.len(),
            libc::MSG_DONTWAIT,
        )
    };
    if n != 5 || reply[0] != b'V' {
        return Err("invalid egress pre-flight verify response".into());
    }
    let observed: [u8; 4] = reply[1..5].try_into().unwrap();
    if observed != policy.approved_exit_ip || observed == policy.host_observed_ip {
        return Err("egress exit IP failed separation check".into());
    }
    Ok(())
}

#[derive(Default, Clone, Copy)]
struct EgressFlow {
    active: bool,
    src_port: u16,
    guest_seq: u32,
    sim_seq: u32,
    responded: bool,
}

trait Tunnel {
    fn check_alive(&mut self) -> bool;
    fn resolve_dns(&mut self, qname: &str) -> std::result::Result<[u8; 4], ()>;
    fn forward_tcp(
        &mut self,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, ()>;
}

struct FdTunnel(i32);

impl Tunnel for FdTunnel {
    fn check_alive(&mut self) -> bool {
        let mut pfd = libc::pollfd {
            fd: self.0,
            events: libc::POLLHUP | libc::POLLERR,
            revents: 0,
        };
        // SAFETY: poll with 0 timeout checks immediate hangup/error state.
        let r = unsafe { libc::poll(&mut pfd, 1, 0) };
        r >= 0 && (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) == 0
    }

    fn resolve_dns(&mut self, qname: &str) -> std::result::Result<[u8; 4], ()> {
        let mut req = Vec::with_capacity(1 + qname.len());
        req.push(b'D');
        req.extend_from_slice(qname.as_bytes());
        // SAFETY: req has exact initialized length on pre-connected tunnel FD 3.
        if unsafe {
            libc::sendto(
                self.0,
                req.as_ptr().cast(),
                req.len(),
                libc::MSG_NOSIGNAL,
                std::ptr::null(),
                0,
            )
        } != req.len() as isize
        {
            return Err(());
        }
        let mut pfd = libc::pollfd {
            fd: self.0,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: single initialized pollfd entry.
        if unsafe { libc::poll(&mut pfd, 1, 800) } != 1 || (pfd.revents & libc::POLLIN) == 0 {
            return Err(());
        }
        let mut resp = [0u8; 8];
        // SAFETY: resp is writable for 8 bytes.
        let n = unsafe {
            libc::recvfrom(
                self.0,
                resp.as_mut_ptr().cast(),
                resp.len(),
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if n != 5 || resp[0] != b'D' {
            return Err(());
        }
        Ok(resp[1..5].try_into().unwrap())
    }

    fn forward_tcp(
        &mut self,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, ()> {
        if payload.len() > 1400 {
            return Err(());
        }
        let mut req = Vec::with_capacity(7 + payload.len());
        req.push(b'T');
        req.extend_from_slice(&dst_ip);
        req.extend_from_slice(&dst_port.to_le_bytes());
        req.extend_from_slice(payload);
        // SAFETY: req is live for req.len() bytes on tunnel FD 3.
        if unsafe {
            libc::sendto(
                self.0,
                req.as_ptr().cast(),
                req.len(),
                libc::MSG_NOSIGNAL,
                std::ptr::null(),
                0,
            )
        } != req.len() as isize
        {
            return Err(());
        }
        let mut pfd = libc::pollfd {
            fd: self.0,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: single initialized pollfd entry.
        if unsafe { libc::poll(&mut pfd, 1, 1000) } != 1 || (pfd.revents & libc::POLLIN) == 0 {
            return Err(());
        }
        let mut resp = [0u8; 1400];
        // SAFETY: resp is writable for 1400 bytes.
        let n = unsafe {
            libc::recvfrom(
                self.0,
                resp.as_mut_ptr().cast(),
                resp.len(),
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if n < 2 || resp[0] != b'T' {
            return Err(());
        }
        Ok(resp[1..n as usize].to_vec())
    }
}

struct EgressEngine {
    guest_mac: [u8; 6],
    guest_ip: [u8; 4],
    gw_ip: [u8; 4],
    policy: EgressPolicy,
    tx_bytes: u32,
    flows: [EgressFlow; 8],
    stats: EgressStats,
}

impl EgressEngine {
    fn new(guest_mac: [u8; 6], policy: EgressPolicy) -> Self {
        let octet = guest_mac[3];
        Self {
            guest_mac,
            guest_ip: [198, 18, octet, 2],
            gw_ip: [198, 18, octet, 1],
            policy,
            tx_bytes: 0,
            flows: [EgressFlow::default(); 8],
            stats: EgressStats::default(),
        }
    }

    fn process<T: Tunnel>(&mut self, frame: &[u8], tunnel: &mut T) -> Option<Vec<Vec<u8>>> {
        if self.stats.killed || !tunnel.check_alive() {
            self.stats.killed = true;
            return None;
        }
        if !(MIN_ETH..=MAX_ETH).contains(&frame.len()) {
            self.stats.dropped += 1;
            return Some(Vec::new());
        }
        if self.stats.tx >= MAX_TX_FRAMES
            || self.tx_bytes.saturating_add(frame.len() as u32) > MAX_TX_BYTES
        {
            self.stats.dropped += 1;
            return Some(Vec::new());
        }
        self.stats.tx += 1;
        self.tx_bytes += frame.len() as u32;
        if frame[6..12] != self.guest_mac {
            self.stats.dropped += 1;
            return Some(Vec::new());
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        let replies = match ethertype {
            0x0806 => self.handle_arp(&frame[14..]),
            0x0800 => self.handle_ipv4(&frame[14..], tunnel)?,
            0x86dd => {
                self.stats.blocked_v6 += 1;
                Vec::new()
            }
            _ => {
                self.stats.dropped += 1;
                Vec::new()
            }
        };
        self.stats.rx += replies.len() as u32;
        Some(replies)
    }

    fn handle_arp(&mut self, arp: &[u8]) -> Vec<Vec<u8>> {
        if arp.len() < 28
            || arp[0..8] != [0, 1, 0x08, 0x00, 6, 4, 0, 1]
            || arp[8..14] != self.guest_mac
        {
            self.stats.dropped += 1;
            return Vec::new();
        }
        let target_ip: [u8; 4] = arp[24..28].try_into().unwrap();
        if target_ip != self.gw_ip {
            return Vec::new();
        }
        let mut reply = [0u8; 28];
        reply[0..8].copy_from_slice(&[0, 1, 0x08, 0x00, 6, 4, 0, 2]);
        reply[8..14].copy_from_slice(&GW_MAC);
        reply[14..18].copy_from_slice(&target_ip);
        reply[18..24].copy_from_slice(&self.guest_mac);
        reply[24..28].copy_from_slice(&arp[14..18]);
        vec![build_eth(self.guest_mac, GW_MAC, 0x0806, &reply)]
    }

    fn handle_ipv4<T: Tunnel>(&mut self, pkt: &[u8], tunnel: &mut T) -> Option<Vec<Vec<u8>>> {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            self.stats.dropped += 1;
            return Some(Vec::new());
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if ihl < 20 || total < ihl || total > pkt.len() || ip_checksum(&pkt[..ihl]) != 0 {
            self.stats.dropped += 1;
            return Some(Vec::new());
        }
        let src: [u8; 4] = pkt[12..16].try_into().unwrap();
        let dst: [u8; 4] = pkt[16..20].try_into().unwrap();
        if src != self.guest_ip {
            self.stats.dropped += 1;
            return Some(Vec::new());
        }
        let payload = &pkt[ihl..total];
        match pkt[9] {
            17 => self.handle_udp(dst, payload, tunnel),
            6 => self.handle_tcp(dst, payload, tunnel),
            _ => {
                self.stats.blocked_policy += 1;
                Some(Vec::new())
            }
        }
    }

    fn handle_udp<T: Tunnel>(
        &mut self,
        dst: [u8; 4],
        udp: &[u8],
        tunnel: &mut T,
    ) -> Option<Vec<Vec<u8>>> {
        if udp.len() < 8 {
            self.stats.dropped += 1;
            return Some(Vec::new());
        }
        let src_port = u16::from_be_bytes([udp[0], udp[1]]);
        let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        let ulen = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        if ulen < 8 || ulen > udp.len() {
            self.stats.dropped += 1;
            return Some(Vec::new());
        }
        if dst != self.gw_ip || dst_port != 53 {
            if is_forbidden_ipv4(dst, self.policy.host_observed_ip) {
                self.stats.blocked_private += 1;
            } else {
                self.stats.blocked_policy += 1;
            }
            return Some(Vec::new());
        }
        let dns = &udp[8..ulen];
        let Some((qname, qtype, qend)) = parse_dns_query(dns) else {
            self.stats.dropped += 1;
            return Some(Vec::new());
        };
        let mut resp = Vec::with_capacity(qend + 16);
        resp.extend_from_slice(&dns[0..2]);
        if qtype == 28 {
            self.stats.blocked_v6 += 1;
            resp.extend_from_slice(&0x8180u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            resp.extend_from_slice(&dns[12..qend]);
        } else if qtype == 1 {
            let Ok(ip) = tunnel.resolve_dns(&qname) else {
                self.stats.killed = true;
                return None;
            };
            // DNS rebinding defense: reject any tunnel answer pointing at host/private/metadata IP.
            if is_forbidden_ipv4(ip, self.policy.host_observed_ip) {
                self.stats.blocked_private += 1;
                resp.extend_from_slice(&0x8183u16.to_be_bytes()); // NXDOMAIN
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
                resp.extend_from_slice(&dns[12..qend]);
            } else {
                self.stats.dns += 1;
                resp.extend_from_slice(&0x8180u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&[0, 0, 0, 0]);
                resp.extend_from_slice(&dns[12..qend]);
                resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                resp.extend_from_slice(&ip);
            }
        } else {
            resp.extend_from_slice(&0x8183u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            resp.extend_from_slice(&dns[12..qend]);
        }
        let mut out_udp = Vec::with_capacity(8 + resp.len());
        out_udp.extend_from_slice(&53u16.to_be_bytes());
        out_udp.extend_from_slice(&src_port.to_be_bytes());
        out_udp.extend_from_slice(&((8 + resp.len()) as u16).to_be_bytes());
        out_udp.extend_from_slice(&[0, 0]);
        out_udp.extend_from_slice(&resp);
        let csum = l4_checksum(self.gw_ip, self.guest_ip, 17, &out_udp);
        out_udp[6..8].copy_from_slice(&(if csum == 0 { 0xffff } else { csum }).to_be_bytes());
        let ip = build_ipv4(self.gw_ip, self.guest_ip, 17, &out_udp);
        Some(vec![build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)])
    }

    fn handle_tcp<T: Tunnel>(
        &mut self,
        dst: [u8; 4],
        tcp: &[u8],
        tunnel: &mut T,
    ) -> Option<Vec<Vec<u8>>> {
        if tcp.len() < 20 {
            self.stats.dropped += 1;
            return Some(Vec::new());
        }
        let doff = ((tcp[12] >> 4) as usize) * 4;
        if doff < 20 || doff > tcp.len() {
            self.stats.dropped += 1;
            return Some(Vec::new());
        }
        let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let flags = tcp[13];
        let payload = &tcp[doff..];
        let syn = (flags & 0x02) != 0;
        let ack = (flags & 0x10) != 0;
        let fin = (flags & 0x01) != 0;
        if (flags & 0x04) != 0 {
            if let Some(f) = self
                .flows
                .iter_mut()
                .find(|f| f.active && f.src_port == src_port)
            {
                f.active = false;
            }
            return Some(Vec::new());
        }
        let forbidden = is_forbidden_ipv4(dst, self.policy.host_observed_ip);
        let allowed = !forbidden
            && dst == self.policy.allowed_dst_ip
            && dst_port == self.policy.allowed_dst_port;
        if !allowed {
            if syn && !ack {
                if forbidden {
                    self.stats.blocked_private += 1;
                } else {
                    self.stats.blocked_policy += 1;
                }
                let ip = build_tcp_segment(
                    (dst, dst_port),
                    (self.guest_ip, src_port),
                    0,
                    seq.wrapping_add(1),
                    0x14,
                    &[],
                );
                return Some(vec![build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)]);
            }
            return Some(Vec::new());
        }
        if syn && !ack {
            let idx = self
                .flows
                .iter()
                .position(|f| f.active && f.src_port == src_port)
                .or_else(|| self.flows.iter().position(|f| !f.active));
            let Some(i) = idx else {
                self.stats.dropped += 1;
                return Some(Vec::new());
            };
            let sim_seq = 0x2000_0000u32.wrapping_add((i as u32) * 0x10000);
            let guest_seq = seq.wrapping_add(1);
            self.flows[i] = EgressFlow {
                active: true,
                src_port,
                guest_seq,
                sim_seq: sim_seq.wrapping_add(1),
                responded: false,
            };
            let ip = build_tcp_segment(
                (dst, dst_port),
                (self.guest_ip, src_port),
                sim_seq,
                guest_seq,
                0x12,
                &[],
            );
            return Some(vec![build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)]);
        }
        let Some(flow) = self
            .flows
            .iter_mut()
            .find(|f| f.active && f.src_port == src_port)
        else {
            return Some(Vec::new());
        };
        if !payload.is_empty() && !flow.responded {
            flow.guest_seq = seq.wrapping_add(payload.len() as u32);
            let Ok(reply_body) = tunnel.forward_tcp(dst, dst_port, payload) else {
                self.stats.killed = true;
                return None;
            };
            self.stats.tcp += 1;
            flow.responded = true;
            let seq_out = flow.sim_seq;
            flow.sim_seq = flow.sim_seq.wrapping_add(reply_body.len() as u32 + 1);
            let ip = build_tcp_segment(
                (dst, dst_port),
                (self.guest_ip, src_port),
                seq_out,
                flow.guest_seq,
                0x19, // PSH+ACK+FIN
                &reply_body,
            );
            return Some(vec![build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)]);
        }
        if fin {
            flow.guest_seq = seq.wrapping_add(payload.len() as u32 + 1);
            let ip = build_tcp_segment(
                (dst, dst_port),
                (self.guest_ip, src_port),
                flow.sim_seq,
                flow.guest_seq,
                0x10,
                &[],
            );
            flow.active = false;
            return Some(vec![build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)]);
        }
        Some(Vec::new())
    }
}

fn parse_dns_query(query: &[u8]) -> Option<(String, u16, usize)> {
    if query.len() < 17 || query.len() > 512 {
        return None;
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if (flags & 0x8000) != 0 || qdcount != 1 {
        return None;
    }
    let mut pos = 12;
    let mut name = String::new();
    let mut labels = 0;
    loop {
        let len = *query.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || labels > 64 || pos + len > query.len() || pos - 12 > 253 {
            return None;
        }
        let label = std::str::from_utf8(&query[pos..pos + len]).ok()?;
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&label.to_ascii_lowercase());
        pos += len;
        labels += 1;
    }
    if labels == 0 || pos + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
    let qclass = u16::from_be_bytes([query[pos + 2], query[pos + 3]]);
    if qclass != 1 {
        return None;
    }
    Some((name, qtype, pos + 4))
}

/// Entrypoint for the isolated, seccomp-locked __secure-egress-v1 process.
pub fn egress_main(arg: &str) -> Result<()> {
    let (mac, policy) = EgressPolicy::decode_arg(arg)?;
    // Move transit tunnel FD 65 onto fixed FD 3 before locking seccomp to FD 3.
    // SAFETY: dup2 + close on transit FD 65 before any untrusted input is read.
    if unsafe { libc::dup2(TUNNEL_TRANSIT_FD, TUNNEL_FD) } != TUNNEL_FD {
        return Err("missing egress tunnel transit FD".into());
    }
    // SAFETY: transit slot 65 is no longer needed after dup2 to FD 3.
    unsafe {
        libc::close(TUNNEL_TRANSIT_FD);
    }
    security::lock_egress()?;
    // SAFETY: FD 0 is the verified connected UnixDatagram socket to controller.
    if unsafe { libc::write(0, b"R".as_ptr().cast(), 1) } != 1 {
        return Err("egress ready signal failed".into());
    }
    let mut engine = EgressEngine::new(mac, policy);
    let mut tunnel = FdTunnel(TUNNEL_FD);
    let mut buf = [0u8; MAX_ETH + 16];
    loop {
        // SAFETY: buf is writable for its exact bounded length.
        let n = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
        let len = n as usize;
        if len == 1 && buf[0] == b'Q' {
            break;
        }
        match engine.process(&buf[..len], &mut tunnel) {
            Some(replies) => {
                let batch = encode_batch(&replies);
                // SAFETY: batch is initialized for its exact length <= MAX_REPLY_BATCH.
                if unsafe { libc::write(0, batch.as_ptr().cast(), batch.len()) }
                    != batch.len() as isize
                {
                    break;
                }
            }
            None => {
                // Active kill-switch tripped: signal controller with 'X' and exit immediately.
                // SAFETY: 1-byte kill-switch notification on FD 0.
                let _ = unsafe { libc::write(0, b"X".as_ptr().cast(), 1) };
                break;
            }
        }
    }
    let s = engine.stats;
    let summary = format!(
        "EGRESS_STATS tx={} rx={} dns={} tcp={} blocked_private={} blocked_policy={} blocked_v6={} dropped={} killed={}\n",
        s.tx,
        s.rx,
        s.dns,
        s.tcp,
        s.blocked_private,
        s.blocked_policy,
        s.blocked_v6,
        s.dropped,
        u8::from(s.killed)
    );
    // SAFETY: FD 1 is the verified summary pipe to controller.
    let _ = unsafe { libc::write(1, summary.as_ptr().cast(), summary.len()) };
    Ok(())
}

pub(super) struct EgressClient {
    socket: UnixDatagram,
    child: Child,
    mac: [u8; 6],
    unit_name: String,
    group: PathBuf,
    finished: bool,
}

impl EgressClient {
    pub(super) fn spawn(
        parent: &Path,
        id: &str,
        policy: EgressPolicy,
        tunnel: OwnedFd,
    ) -> Result<Self> {
        let mac = pick_virtual_mac()?;
        let arg = policy.encode_arg(&mac);
        let unit_name = format!("vm-egress-{id}.scope");
        let group = parent.join(&unit_name);
        if group.exists() {
            return Err("egress unit already exists".into());
        }
        trusted_tool("/usr/bin/systemd-run")?;
        trusted_tool("/usr/bin/bwrap")?;
        let (socket, peer) = UnixDatagram::pair().map_err(|e| e.to_string())?;
        socket
            .set_read_timeout(Some(Duration::from_millis(1500)))
            .map_err(|e| e.to_string())?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut cmd = Command::new("/usr/bin/systemd-run");
        environment(&mut cmd);
        cmd.args([
            "--user",
            "--scope",
            "--quiet",
            "--unit",
            &unit_name,
            "-p",
            &format!("MemoryMax={}", security::NETSIM_MEMORY),
            "-p",
            "MemorySwapMax=0",
            "-p",
            "TasksMax=4",
            "-p",
            "CPUQuota=50%",
            "-p",
            "OOMPolicy=kill",
            "-p",
            "RuntimeMaxSec=20s",
            "-p",
            "TimeoutStopSec=1s",
            "--",
            "/usr/bin/bwrap",
            "--unshare-all",
            "--unshare-user",
            "--unshare-cgroup",
            "--disable-userns",
            "--assert-userns-disabled",
            "--die-with-parent",
            "--new-session",
            "--uid",
            "65534",
            "--gid",
            "65534",
            "--cap-drop",
            "ALL",
            "--hostname",
            "vm-egress",
            "--clearenv",
            "--setenv",
            "LANG",
            "C",
            "--setenv",
            "LC_ALL",
            "C",
            "--chdir",
            "/",
            "--dir",
            "/app",
            "--ro-bind",
        ])
        .arg(&exe)
        .arg("/app/egress")
        .args([
            "--dir",
            "/usr",
            "--dir",
            "/usr/lib",
            "--dir",
            "/usr/lib/x86_64-linux-gnu",
            "--symlink",
            "usr/lib",
            "/lib",
            "--dir",
            "/lib64",
        ]);
        for library in ["libc.so.6", "libgcc_s.so.1"] {
            let path = format!("/usr/lib/x86_64-linux-gnu/{library}");
            cmd.args(["--ro-bind", &path, &path]);
        }
        cmd.args([
            "--ro-bind",
            "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "/lib64/ld-linux-x86-64.so.2",
            "--proc",
            "/proc",
            "--remount-ro",
            "/proc",
            "--remount-ro",
            "/",
            "--",
            "/app/egress",
            "__secure-egress-v1",
            &arg,
        ]);
        // SAFETY: duplicating live peer socket with CLOEXEC for stdin handoff.
        let dup = unsafe { libc::fcntl(peer.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if dup < 0 {
            return Err("cannot duplicate egress socket".into());
        }
        // SAFETY: dup is a fresh unique descriptor owned here.
        let peer_fd = unsafe { OwnedFd::from_raw_fd(dup) };
        drop(peer);
        let raw_tunnel = tunnel.into_raw_fd();
        // SAFETY: async-signal-safe dup2/fcntl to hand off pre-connected tunnel FD on slot 65.
        unsafe {
            cmd.pre_exec(move || {
                let r = if raw_tunnel == TUNNEL_TRANSIT_FD {
                    libc::fcntl(raw_tunnel, libc::F_SETFD, 0)
                } else {
                    libc::dup2(raw_tunnel, TUNNEL_TRANSIT_FD)
                };
                if r < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd.stdin(Stdio::from(peer_fd))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        security::arm_parent_death(&mut cmd);
        security::close_extra_fds(&mut cmd, Some(TUNNEL_TRANSIT_FD));
        let spawn_result = cmd.spawn().map_err(|e| e.to_string());
        // SAFETY: parent closes its own copy of raw_tunnel after fork/spawn.
        unsafe {
            libc::close(raw_tunnel);
        }
        let child = spawn_result?;
        let client = Self {
            socket,
            child,
            mac,
            unit_name,
            group,
            finished: false,
        };
        let mut ready = [0u8; 4];
        let n = client
            .socket
            .recv(&mut ready)
            .map_err(|_| "egress failed startup attestation")?;
        if n != 1 || ready[0] != b'R' {
            return Err("invalid egress ready byte".into());
        }
        attest_worker(&client.group)?.require_locked()?;
        for (file, expected) in [
            ("memory.max", security::NETSIM_MEMORY.to_string()),
            ("memory.swap.max", "0".into()),
            ("pids.max", "4".into()),
            ("cpu.max", "50000 100000".into()),
        ] {
            let actual = fs::read_to_string(client.group.join(file))
                .map_err(|e| format!("egress {file}: {e}"))?;
            if actual.trim() != expected {
                return Err(format!("egress {file} mismatch: {}", actual.trim()));
            }
        }
        client
            .socket
            .set_read_timeout(Some(Duration::from_millis(1200)))
            .map_err(|e| e.to_string())?;
        Ok(client)
    }

    pub(super) fn mac(&self) -> &[u8; 6] {
        &self.mac
    }

    pub(super) fn exchange(&self, frame: &[u8]) -> Result<Vec<u8>> {
        if !(MIN_ETH..=MAX_ETH).contains(&frame.len()) {
            return Ok(vec![b'N', 0]);
        }
        self.socket
            .send(frame)
            .map_err(|_| "egress TX forward failed")?;
        let mut raw = vec![0u8; MAX_REPLY_BATCH + 1];
        let n = self
            .socket
            .recv(&mut raw)
            .map_err(|_| "egress RX reply failed")?;
        if n == 1 && raw[0] == b'X' {
            return Err("dedicated egress kill-switch tripped".into());
        }
        if n == 0 || n > MAX_REPLY_BATCH {
            return Err("invalid egress batch length".into());
        }
        let mut out = Vec::with_capacity(1 + n);
        out.push(b'N');
        out.extend_from_slice(&raw[..n]);
        Ok(out)
    }

    fn kill_scope(&self) -> Result<()> {
        if !group_empty(&self.group)? && fs::write(self.group.join("cgroup.kill"), b"1").is_err() {
            helper_status(&["kill", "--kill-whom=all", "--signal=KILL", &self.unit_name])?;
        }
        let start = Instant::now();
        while !group_empty(&self.group)? {
            if start.elapsed() > Duration::from_secs(2) {
                return Err("egress disposal unconfirmed".into());
            }
            sleep(Duration::from_millis(10));
        }
        let _ = helper_status(&["reset-failed", &self.unit_name]);
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<EgressStats> {
        self.finished = true;
        let peak = fs::read_to_string(self.group.join("memory.peak"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let _ = self.socket.send(b"Q");
        let mut out = String::new();
        if let Some(mut stdout) = self.child.stdout.take() {
            let _ = stdout.read_to_string(&mut out);
        }
        let start = Instant::now();
        let status = loop {
            if let Some(s) = self.child.try_wait().map_err(|e| e.to_string())? {
                break Some(s);
            }
            if start.elapsed() > Duration::from_secs(1) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                break None;
            }
            sleep(Duration::from_millis(10));
        };
        self.kill_scope()?;
        if !status.is_some_and(|s| s.success()) {
            return Err("egress process did not exit cleanly".into());
        }
        let mut stats = parse_egress_stats(&out)?;
        if stats.killed {
            return Err("egress kill-switch was active".into());
        }
        stats.peak_bytes = peak;
        Ok(stats)
    }
}

impl Drop for EgressClient {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.socket.send(b"Q");
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = self.kill_scope();
        }
    }
}

fn parse_egress_stats(line: &str) -> Result<EgressStats> {
    let rest = line
        .trim()
        .strip_prefix("EGRESS_STATS ")
        .ok_or("missing EGRESS_STATS")?;
    let mut s = EgressStats::default();
    let mut seen = 0u32;
    for part in rest.split(' ') {
        let (k, v) = part.split_once('=').ok_or("bad EGRESS_STATS field")?;
        let val: u32 = v.parse().map_err(|_| "bad EGRESS_STATS int")?;
        match k {
            "tx" => s.tx = val,
            "rx" => s.rx = val,
            "dns" => s.dns = val,
            "tcp" => s.tcp = val,
            "blocked_private" => s.blocked_private = val,
            "blocked_policy" => s.blocked_policy = val,
            "blocked_v6" => s.blocked_v6 = val,
            "dropped" => s.dropped = val,
            "killed" => s.killed = val != 0,
            _ => return Err("unknown EGRESS_STATS key".into()),
        }
        seen += 1;
    }
    if seen != 9 {
        return Err("incomplete EGRESS_STATS".into());
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeTunnel {
        alive: bool,
        dns_ip: [u8; 4],
    }
    impl Tunnel for FakeTunnel {
        fn check_alive(&mut self) -> bool {
            self.alive
        }
        fn resolve_dns(&mut self, _qname: &str) -> std::result::Result<[u8; 4], ()> {
            if self.alive { Ok(self.dns_ip) } else { Err(()) }
        }
        fn forward_tcp(
            &mut self,
            _dst_ip: [u8; 4],
            _dst_port: u16,
            _payload: &[u8],
        ) -> std::result::Result<Vec<u8>, ()> {
            if self.alive {
                Ok(b"HTTP/1.0 200 OK\r\n\r\nTUNNEL_OK\n".to_vec())
            } else {
                Err(())
            }
        }
    }

    #[test]
    fn policy_rejects_same_ip_and_private_ranges() {
        let make = |exit: [u8; 4], host: [u8; 4], dst: [u8; 4], port: u16| {
            let mut b = [0u8; 20];
            b[..4].copy_from_slice(b"EGR1");
            b[4..8].copy_from_slice(&exit);
            b[8..12].copy_from_slice(&host);
            b[12..16].copy_from_slice(&dst);
            b[16..18].copy_from_slice(&port.to_le_bytes());
            b
        };
        assert!(
            EgressPolicy::parse(&make(
                [198, 51, 100, 9],
                [203, 0, 113, 1],
                [192, 0, 2, 80],
                80
            ))
            .is_ok()
        );
        // Same exit & host IP (NAT leak) rejected
        assert!(
            EgressPolicy::parse(&make(
                [203, 0, 113, 1],
                [203, 0, 113, 1],
                [192, 0, 2, 80],
                80
            ))
            .is_err()
        );
        // Private / metadata / loopback targets rejected
        for bad in [
            [127, 0, 0, 1],
            [10, 0, 0, 1],
            [172, 16, 0, 1],
            [192, 168, 1, 1],
            [169, 254, 169, 254],
            [100, 64, 0, 1],
            [224, 0, 0, 1],
        ] {
            assert!(
                EgressPolicy::parse(&make([198, 51, 100, 9], [203, 0, 113, 1], bad, 80)).is_err()
            );
        }
    }

    #[test]
    fn firewall_blocks_private_dns_rebinding_and_kill_switch_trips() {
        let mac = [0x02, 0x56, 0x4d, 55, 0x01, 0x02];
        let guest_ip = [198, 18, 55, 2];
        let gw_ip = [198, 18, 55, 1];
        let policy = EgressPolicy {
            approved_exit_ip: [198, 51, 100, 9],
            host_observed_ip: [203, 0, 113, 1],
            allowed_dst_ip: [192, 0, 2, 80],
            allowed_dst_port: 80,
        };
        let mut eng = EgressEngine::new(mac, policy);
        let mut tun = FakeTunnel {
            alive: true,
            dns_ip: [169, 254, 169, 254], // DNS rebinding attack to cloud metadata!
        };

        // 1. DNS rebinding answer pointing to 169.254.169.254 must be blocked (NXDOMAIN)
        let mut dns = vec![0xaa, 0xbb, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        dns.extend_from_slice(b"\x04evil\x04test\x00\x00\x01\x00\x01");
        let mut udp = Vec::new();
        udp.extend_from_slice(&40000u16.to_be_bytes());
        udp.extend_from_slice(&53u16.to_be_bytes());
        udp.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(&dns);
        let csum = l4_checksum(guest_ip, gw_ip, 17, &udp);
        udp[6..8].copy_from_slice(&csum.to_be_bytes());
        let frame = build_eth(GW_MAC, mac, 0x0800, &build_ipv4(guest_ip, gw_ip, 17, &udp));
        let r = eng.process(&frame, &mut tun).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(eng.stats.blocked_private, 1);
        assert_eq!(eng.stats.dns, 0);

        // 2. TCP SYN to metadata 169.254.169.254 -> RST + blocked_private
        let meta = build_eth(
            GW_MAC,
            mac,
            0x0800,
            &build_tcp_segment(
                (guest_ip, 40001),
                ([169, 254, 169, 254], 80),
                1,
                0,
                0x02,
                &[],
            ),
        );
        let r = eng.process(&meta, &mut tun).unwrap();
        assert_eq!(r[0][14 + 20 + 13], 0x14);
        assert_eq!(eng.stats.blocked_private, 2);

        // 3. Tunnel drops -> kill-switch returns None immediately
        tun.alive = false;
        assert!(eng.process(&meta, &mut tun).is_none());
        assert!(eng.stats.killed);
    }

    fn run_fuzz_egress_firewall(
        mut seed: u64,
        limit: Option<usize>,
        budget: Option<std::time::Duration>,
    ) -> u64 {
        struct GuardTunnel {
            host_ip: [u8; 4],
        }
        impl Tunnel for GuardTunnel {
            fn check_alive(&mut self) -> bool {
                true
            }
            fn resolve_dns(&mut self, _qname: &str) -> std::result::Result<[u8; 4], ()> {
                Ok([192, 0, 2, 80])
            }
            fn forward_tcp(
                &mut self,
                dst_ip: [u8; 4],
                dst_port: u16,
                _payload: &[u8],
            ) -> std::result::Result<Vec<u8>, ()> {
                assert!(!is_forbidden_ipv4(dst_ip, self.host_ip));
                assert_eq!(dst_ip, [192, 0, 2, 80]);
                assert_eq!(dst_port, 80);
                Ok(b"OK".to_vec())
            }
        }
        let mac = [0x02, 0x56, 0x4d, 33, 0xaa, 0xbb];
        let policy = EgressPolicy {
            approved_exit_ip: [198, 51, 100, 9],
            host_observed_ip: [203, 0, 113, 1],
            allowed_dst_ip: [192, 0, 2, 80],
            allowed_dst_port: 80,
        };
        let mut tun = GuardTunnel {
            host_ip: policy.host_observed_ip,
        };
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut buf = vec![0u8; 1600];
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
            let mut eng = EgressEngine::new(mac, policy);
            let len = (next() as usize) % 1600;
            for b in &mut buf[..len] {
                *b = next() as u8;
            }
            let _ = EgressPolicy::parse(&buf[..len.min(32)]);
            if len >= 34 && iters.is_multiple_of(2) {
                buf[6..12].copy_from_slice(&mac);
                buf[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
                buf[14] = 0x45;
                buf[16..18].copy_from_slice(&((len - 14) as u16).to_be_bytes());
                buf[23] = if iters.is_multiple_of(4) { 6 } else { 17 };
                buf[26..30].copy_from_slice(&[198, 18, 33, 2]);
                buf[24..26].fill(0);
                let c = ip_checksum(&buf[14..34]);
                buf[24..26].copy_from_slice(&c.to_be_bytes());
            }
            if let Some(replies) = eng.process(&buf[..len], &mut tun) {
                for r in &replies {
                    assert!((MIN_ETH..=MAX_ETH).contains(&r.len()));
                }
            }
            iters += 1;
        }
        iters
    }

    #[test]
    fn fuzz_egress_firewall_never_forwards_forbidden_ips() {
        run_fuzz_egress_firewall(0x517c_c1b7_2722_0a95, Some(20_000), None);
    }

    #[test]
    #[ignore]
    fn fuzz_long_egress_firewall_never_forwards_forbidden_ips() {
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
                host_security::random_bytes(&mut raw).unwrap();
                u64::from_le_bytes(raw) | 1
            });
        let started = std::time::Instant::now();
        let iters = run_fuzz_egress_firewall(seed, None, Some(budget));
        let elapsed = started.elapsed().as_secs_f64();
        println!(
            "[fuzz-long] target=egress_firewall seed=0x{seed:016x} iters={iters} elapsed={elapsed:.2}s rate={:.0}/s",
            iters as f64 / elapsed.max(1e-6)
        );
    }
}
