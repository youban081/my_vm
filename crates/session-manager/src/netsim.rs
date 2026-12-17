//! Isolated, seccomp-locked mock network simulator (__secure-net-v1).
//! Never creates host sockets or routes to host/LAN/Internet. Pure in-memory ARP/ICMP/DNS/HTTP mock.
use super::*;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::process::Child;

pub(super) const MIN_ETH: usize = 14;
pub(super) const MAX_ETH: usize = 1514;
const MAX_TX_FRAMES: u32 = 128;
const MAX_TX_BYTES: u32 = 131_072;
pub(super) const MAX_REPLY_BATCH: usize = 1 + 2 * (2 + MAX_ETH);
pub(super) const GW_MAC: [u8; 6] = [0x02, 0x56, 0x4d, 0x00, 0x00, 0x01];
pub(super) const TARGET_GET: &[u8] = b"GET /tls-target HTTP/1.0\r\nHost: example.test\r\n\r\n";
// Ciphertext stream for in-guest TLS (download VM only). The simulator never parses the
// stream: it re-segments opaque bytes and enforces size and frame budgets.
const STREAM_PORT: u16 = 443;
const POKE_PORT: u16 = 4433;
const STREAM_SEG: usize = 1460;
const STREAM_UP_MAX: usize = 64 * 1024;
const STREAM_DOWN_MAX: usize = 1536 * 1024;
const STREAM_QUEUE_MAX: usize = 64 * 1024;
pub(super) const STREAM_CHUNK_MAX: usize = 16 * 1024;
const STREAM_TX_FRAMES: u32 = 8192;
const STREAM_TX_BYTES: u32 = 1 << 20;
pub(super) const TARGET_MAX: usize = 2400;
pub(super) const STATUS_UP: u8 = 0x01;
pub(super) const STATUS_ROOM: u8 = 0x02;
const HTTP_RESPONSE: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 19\r\nConnection: close\r\n\r\nMY_VM_MOCK_HTTP_OK\n";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NetStats {
    pub tx: u32,
    pub rx: u32,
    pub dns: u32,
    pub http: u32,
    pub icmp: u32,
    pub arp: u32,
    pub blocked_ext: u32,
    pub blocked_v6: u32,
    pub dropped: u32,
    pub flood: bool,
    pub peak_bytes: u64,
}

#[derive(Default, Clone, Copy)]
struct TcpFlow {
    active: bool,
    src_port: u16,
    guest_seq: u32,
    sim_seq: u32,
    responded: bool,
}

#[derive(Default)]
struct Stream {
    target: Option<Vec<u8>>,
    served_target: bool,
    active: bool,
    src_port: u16,
    guest_seq: u32,
    sim_seq: u32,
    guest_ack: u32,
    guest_win: u32,
    up: Vec<u8>,
    up_total: usize,
    down: std::collections::VecDeque<u8>,
    down_total: usize,
    down_closed: bool,
    fin_sent: bool,
}

pub struct Engine {
    guest_mac: [u8; 6],
    guest_ip: [u8; 4],
    gw_ip: [u8; 4],
    http_ip: [u8; 4],
    tx_bytes: u32,
    flows: [TcpFlow; 8],
    stream: Stream,
    pub stats: NetStats,
}

pub(super) fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let Some(&b) = rem.first() {
        sum += u32::from(b) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(super) fn l4_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in [
        [src[0], src[1]],
        [src[2], src[3]],
        [dst[0], dst[1]],
        [dst[2], dst[3]],
        [0, proto],
        (payload.len() as u16).to_be_bytes(),
    ] {
        sum += u32::from(u16::from_be_bytes(pair));
    }
    let (chunks, rem) = payload.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let Some(&b) = rem.first() {
        sum += u32::from(b) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(super) fn build_eth(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src);
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub(super) fn build_ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let total = (20 + payload.len()) as u16;
    let mut ip = Vec::with_capacity(total as usize);
    ip.extend_from_slice(&[0x45, 0x00]);
    ip.extend_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, proto, 0, 0]);
    ip.extend_from_slice(&src);
    ip.extend_from_slice(&dst);
    let csum = ip_checksum(&ip);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    ip.extend_from_slice(payload);
    ip
}

pub(super) fn build_tcp_segment(
    src: ([u8; 4], u16),
    dst: ([u8; 4], u16),
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let (src_ip, src_port) = src;
    let (dst_ip, dst_port) = dst;
    let mut tcp = Vec::with_capacity(20 + payload.len());
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(0x50); // data offset = 5 (20 bytes)
    tcp.push(flags);
    tcp.extend_from_slice(&4096u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0, 0, 0]); // checksum + urgent
    tcp.extend_from_slice(payload);
    let csum = l4_checksum(src_ip, dst_ip, 6, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    build_ipv4(src_ip, dst_ip, 6, &tcp)
}

impl Engine {
    pub fn new(guest_mac: [u8; 6]) -> Self {
        let octet = guest_mac[3];
        Self {
            guest_mac,
            guest_ip: [198, 18, octet, 2],
            gw_ip: [198, 18, octet, 1],
            http_ip: [198, 18, octet, 10],
            tx_bytes: 0,
            flows: [TcpFlow::default(); 8],
            stream: Stream::default(),
            stats: NetStats::default(),
        }
    }

    pub fn process(&mut self, frame: &[u8]) -> Vec<Vec<u8>> {
        if !(MIN_ETH..=MAX_ETH).contains(&frame.len()) {
            self.stats.dropped += 1;
            return Vec::new();
        }
        let (max_frames, max_bytes) = if self.stream.target.is_some() {
            (STREAM_TX_FRAMES, STREAM_TX_BYTES)
        } else {
            (MAX_TX_FRAMES, MAX_TX_BYTES)
        };
        if self.stats.tx >= max_frames
            || self.tx_bytes.saturating_add(frame.len() as u32) > max_bytes
        {
            self.stats.flood = true;
            self.stats.dropped += 1;
            return Vec::new();
        }
        self.stats.tx += 1;
        self.tx_bytes += frame.len() as u32;
        if frame[6..12] != self.guest_mac {
            self.stats.dropped += 1;
            return Vec::new();
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        let replies = match ethertype {
            0x0806 => self.handle_arp(&frame[14..]),
            0x0800 => self.handle_ipv4(&frame[14..]),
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
        replies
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
        if target_ip != self.gw_ip && target_ip != self.http_ip {
            return Vec::new();
        }
        self.stats.arp += 1;
        let mut reply = [0u8; 28];
        reply[0..8].copy_from_slice(&[0, 1, 0x08, 0x00, 6, 4, 0, 2]);
        reply[8..14].copy_from_slice(&GW_MAC);
        reply[14..18].copy_from_slice(&target_ip);
        reply[18..24].copy_from_slice(&self.guest_mac);
        reply[24..28].copy_from_slice(&arp[14..18]);
        vec![build_eth(self.guest_mac, GW_MAC, 0x0806, &reply)]
    }

    fn handle_ipv4(&mut self, pkt: &[u8]) -> Vec<Vec<u8>> {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            self.stats.dropped += 1;
            return Vec::new();
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if ihl < 20 || total < ihl || total > pkt.len() || ip_checksum(&pkt[..ihl]) != 0 {
            self.stats.dropped += 1;
            return Vec::new();
        }
        let src: [u8; 4] = pkt[12..16].try_into().unwrap();
        let dst: [u8; 4] = pkt[16..20].try_into().unwrap();
        if src != self.guest_ip {
            self.stats.dropped += 1;
            return Vec::new();
        }
        let payload = &pkt[ihl..total];
        match pkt[9] {
            1 => self.handle_icmp(dst, payload),
            17 => self.handle_udp(dst, payload),
            6 => self.handle_tcp(dst, payload),
            _ => {
                self.stats.blocked_ext += 1;
                Vec::new()
            }
        }
    }

    fn handle_icmp(&mut self, dst: [u8; 4], icmp: &[u8]) -> Vec<Vec<u8>> {
        if icmp.len() < 8 || icmp[0] != 8 || icmp[1] != 0 || ip_checksum(icmp) != 0 {
            self.stats.dropped += 1;
            return Vec::new();
        }
        if dst != self.gw_ip && dst != self.http_ip {
            self.stats.blocked_ext += 1;
            return Vec::new();
        }
        self.stats.icmp += 1;
        let mut reply = icmp.to_vec();
        reply[0] = 0;
        reply[2] = 0;
        reply[3] = 0;
        let csum = ip_checksum(&reply);
        reply[2..4].copy_from_slice(&csum.to_be_bytes());
        let ip = build_ipv4(dst, self.guest_ip, 1, &reply);
        vec![build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)]
    }

    fn handle_udp(&mut self, dst: [u8; 4], udp: &[u8]) -> Vec<Vec<u8>> {
        if udp.len() < 8 {
            self.stats.dropped += 1;
            return Vec::new();
        }
        let src_port = u16::from_be_bytes([udp[0], udp[1]]);
        let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        let ulen = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        if ulen < 8 || ulen > udp.len() {
            self.stats.dropped += 1;
            return Vec::new();
        }
        if dst == self.http_ip && dst_port == POKE_PORT && self.stream.target.is_some() {
            // The guest client pokes while it waits; queued ciphertext rides on the reply.
            return self.stream_segments();
        }
        if dst != self.gw_ip || dst_port != 53 {
            self.stats.blocked_ext += 1;
            return Vec::new();
        }
        let dns = &udp[8..ulen];
        let Some(dns_reply) = self.build_dns_reply(dns) else {
            self.stats.dropped += 1;
            return Vec::new();
        };
        self.stats.dns += 1;
        let mut out_udp = Vec::with_capacity(8 + dns_reply.len());
        out_udp.extend_from_slice(&53u16.to_be_bytes());
        out_udp.extend_from_slice(&src_port.to_be_bytes());
        out_udp.extend_from_slice(&((8 + dns_reply.len()) as u16).to_be_bytes());
        out_udp.extend_from_slice(&[0, 0]);
        out_udp.extend_from_slice(&dns_reply);
        let csum = l4_checksum(self.gw_ip, self.guest_ip, 17, &out_udp);
        out_udp[6..8].copy_from_slice(&(if csum == 0 { 0xffff } else { csum }).to_be_bytes());
        let ip = build_ipv4(self.gw_ip, self.guest_ip, 17, &out_udp);
        vec![build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)]
    }

    fn build_dns_reply(&self, query: &[u8]) -> Option<Vec<u8>> {
        if query.len() < 17 || query.len() > 512 {
            return None;
        }
        let flags = u16::from_be_bytes([query[2], query[3]]);
        let qdcount = u16::from_be_bytes([query[4], query[5]]);
        if (flags & 0x8000) != 0 || qdcount != 1 {
            return None;
        }
        let mut pos = 12;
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
        let qend = pos + 4;
        let mut resp = Vec::with_capacity(qend + 16);
        resp.extend_from_slice(&query[0..2]); // txid
        let (rflags, ancount): (u16, u16) = match qtype {
            1 => (0x8180, 1),  // A -> mock http_ip
            28 => (0x8180, 0), // AAAA -> NOERROR empty (IPv6 blocked)
            _ => (0x8183, 0),  // NXDOMAIN
        };
        resp.extend_from_slice(&rflags.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        resp.extend_from_slice(&ancount.to_be_bytes());
        resp.extend_from_slice(&[0, 0, 0, 0]); // nscount, arcount
        resp.extend_from_slice(&query[12..qend]);
        if ancount == 1 {
            resp.extend_from_slice(&[0xc0, 0x0c]); // pointer to QNAME at offset 12
            resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
            resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
            resp.extend_from_slice(&60u32.to_be_bytes()); // TTL 60
            resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH 4
            resp.extend_from_slice(&self.http_ip);
        }
        Some(resp)
    }

    fn handle_tcp(&mut self, dst: [u8; 4], tcp: &[u8]) -> Vec<Vec<u8>> {
        if tcp.len() < 20 {
            self.stats.dropped += 1;
            return Vec::new();
        }
        let doff = ((tcp[12] >> 4) as usize) * 4;
        if doff < 20 || doff > tcp.len() {
            self.stats.dropped += 1;
            return Vec::new();
        }
        let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let flags = tcp[13];
        let payload = &tcp[doff..];
        let syn = (flags & 0x02) != 0;
        let ack = (flags & 0x10) != 0;
        let fin = (flags & 0x01) != 0;
        let rst = (flags & 0x04) != 0;
        if rst {
            if let Some(f) = self
                .flows
                .iter_mut()
                .find(|f| f.active && f.src_port == src_port)
            {
                f.active = false;
            }
            return Vec::new();
        }
        if dst == self.http_ip && dst_port == STREAM_PORT && self.stream.target.is_some() {
            return self.handle_stream(tcp, payload);
        }
        if dst != self.http_ip || dst_port != 80 {
            if syn && !ack {
                self.stats.blocked_ext += 1;
                let ip = build_tcp_segment(
                    (dst, dst_port),
                    (self.guest_ip, src_port),
                    0,
                    seq.wrapping_add(1),
                    0x14, // RST+ACK
                    &[],
                );
                return vec![build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)];
            }
            return Vec::new();
        }
        if syn && !ack {
            let idx = self
                .flows
                .iter()
                .position(|f| f.active && f.src_port == src_port)
                .or_else(|| self.flows.iter().position(|f| !f.active));
            let Some(i) = idx else {
                self.stats.dropped += 1;
                return Vec::new();
            };
            let sim_seq = 0x1000_0000u32.wrapping_add((i as u32) * 0x10000);
            let guest_seq = seq.wrapping_add(1);
            self.flows[i] = TcpFlow {
                active: true,
                src_port,
                guest_seq,
                sim_seq: sim_seq.wrapping_add(1),
                responded: false,
            };
            let ip = build_tcp_segment(
                (self.http_ip, 80),
                (self.guest_ip, src_port),
                sim_seq,
                guest_seq,
                0x12, // SYN+ACK
                &[],
            );
            return vec![build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)];
        }
        let Some(flow) = self
            .flows
            .iter_mut()
            .find(|f| f.active && f.src_port == src_port)
        else {
            return Vec::new();
        };
        if !payload.is_empty() && !flow.responded {
            flow.guest_seq = seq.wrapping_add(payload.len() as u32);
            let valid_http = (payload.starts_with(b"GET ") || payload.starts_with(b"HEAD "))
                && payload.windows(2).any(|w| w == b"\r\n");
            if !valid_http {
                self.stats.dropped += 1;
                let ip = build_tcp_segment(
                    (self.http_ip, 80),
                    (self.guest_ip, src_port),
                    flow.sim_seq,
                    flow.guest_seq,
                    0x14, // RST+ACK
                    &[],
                );
                flow.active = false;
                return vec![build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)];
            }
            self.stats.http += 1;
            flow.responded = true;
            let target_response;
            let body = if payload == TARGET_GET {
                let Some(target) = self
                    .stream
                    .target
                    .as_ref()
                    .filter(|_| !self.stream.served_target)
                else {
                    return Vec::new();
                };
                self.stream.served_target = true;
                let mut out = format!(
                    "HTTP/1.0 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    target.len()
                )
                .into_bytes();
                out.extend_from_slice(target);
                target_response = out;
                &target_response[..]
            } else if payload.starts_with(b"HEAD ") {
                &HTTP_RESPONSE[..HTTP_RESPONSE.len() - 19]
            } else if payload == b"GET /handoff HTTP/1.0\r\nHost: example.test\r\n\r\n" {
                b"HTTP/1.0 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\n#!/bin/sh\nexit 23\n"
            } else {
                HTTP_RESPONSE
            };
            let seq_out = flow.sim_seq;
            flow.sim_seq = flow.sim_seq.wrapping_add(body.len() as u32 + 1);
            let ip = build_tcp_segment(
                (self.http_ip, 80),
                (self.guest_ip, src_port),
                seq_out,
                flow.guest_seq,
                0x19, // PSH+ACK+FIN
                body,
            );
            return vec![build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)];
        }
        if fin {
            flow.guest_seq = seq.wrapping_add(payload.len() as u32 + 1);
            let ip = build_tcp_segment(
                (self.http_ip, 80),
                (self.guest_ip, src_port),
                flow.sim_seq,
                flow.guest_seq,
                0x10, // ACK
                &[],
            );
            flow.active = false;
            return vec![build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)];
        }
        Vec::new()
    }
}

impl Engine {
    /// Host-supplied answer for GET /tls-target. Enables stream mode once.
    pub fn set_target(&mut self, target: &[u8]) -> Result<()> {
        let printable = target
            .iter()
            .all(|&b| b == b'\n' || (0x21..0x7f).contains(&b));
        if self.stream.target.is_some()
            || target.is_empty()
            || target.len() > TARGET_MAX
            || !printable
        {
            return Err("invalid stream target".into());
        }
        self.stream.target = Some(target.to_vec());
        Ok(())
    }

    /// Queue ciphertext from the gateway for the guest.
    pub fn push_down(&mut self, data: &[u8]) -> Result<()> {
        let st = &mut self.stream;
        if st.target.is_none()
            || st.down_closed
            || data.is_empty()
            || data.len() > STREAM_CHUNK_MAX
            || st.down.len() + data.len() > STREAM_QUEUE_MAX
            || st.down_total + data.len() > STREAM_DOWN_MAX
        {
            return Err("stream downstream rejected".into());
        }
        st.down.extend(data);
        st.down_total += data.len();
        Ok(())
    }

    pub fn close_down(&mut self) {
        self.stream.down_closed = true;
    }

    /// Ciphertext the guest sent since the last call (forwarded upstream by the controller).
    pub fn take_upstream(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.stream.up)
    }

    /// Bit flags for the controller: upstream bytes pending, room for more downstream.
    pub fn stream_status(&self) -> u8 {
        let st = &self.stream;
        let mut flags = 0;
        if !st.up.is_empty() {
            flags |= STATUS_UP;
        }
        if st.active && !st.down_closed && st.down.len() < STREAM_QUEUE_MAX - STREAM_CHUNK_MAX {
            flags |= STATUS_ROOM;
        }
        flags
    }

    pub fn stream_enabled(&self) -> bool {
        self.stream.target.is_some()
    }

    fn stream_segment(&self, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let ip = build_tcp_segment(
            (self.http_ip, STREAM_PORT),
            (self.guest_ip, self.stream.src_port),
            seq,
            self.stream.guest_seq,
            flags,
            payload,
        );
        build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)
    }

    // Up to two segments of queued ciphertext, within the guest's advertised window.
    fn stream_segments(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if !self.stream.active {
            return out;
        }
        let mut chunk = [0u8; STREAM_SEG];
        while out.len() < 2 && !self.stream.down.is_empty() {
            let inflight = self.stream.sim_seq.wrapping_sub(self.stream.guest_ack) as usize;
            let window = (self.stream.guest_win as usize).min(32 * 1024);
            let take = STREAM_SEG
                .min(self.stream.down.len())
                .min(window.saturating_sub(inflight));
            if take == 0 {
                break;
            }
            for (slot, byte) in chunk.iter_mut().zip(self.stream.down.drain(..take)) {
                *slot = byte;
            }
            let seq = self.stream.sim_seq;
            self.stream.sim_seq = seq.wrapping_add(take as u32);
            out.push(self.stream_segment(seq, 0x18, &chunk[..take])); // PSH+ACK
        }
        if out.len() < 2
            && self.stream.down.is_empty()
            && self.stream.down_closed
            && !self.stream.fin_sent
        {
            let seq = self.stream.sim_seq;
            self.stream.sim_seq = seq.wrapping_add(1);
            self.stream.fin_sent = true;
            out.push(self.stream_segment(seq, 0x11, &[])); // FIN+ACK
        }
        out
    }

    fn handle_stream(&mut self, tcp: &[u8], payload: &[u8]) -> Vec<Vec<u8>> {
        let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let ackno = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
        let flags = tcp[13];
        let win = u32::from(u16::from_be_bytes([tcp[14], tcp[15]]));
        let (syn, ack, fin, rst) = (
            flags & 0x02 != 0,
            flags & 0x10 != 0,
            flags & 0x01 != 0,
            flags & 0x04 != 0,
        );
        if rst {
            if self.stream.src_port == src_port {
                self.stream.active = false;
            }
            return Vec::new();
        }
        if syn && !ack {
            // One stream per session; a second connection is refused.
            if self.stream.active || self.stream.fin_sent || self.stream.up_total > 0 {
                self.stats.dropped += 1;
                return Vec::new();
            }
            let iss = 0x2000_0000u32;
            let st = &mut self.stream;
            st.active = true;
            st.src_port = src_port;
            st.guest_seq = seq.wrapping_add(1);
            st.sim_seq = iss.wrapping_add(1);
            st.guest_ack = st.sim_seq;
            st.guest_win = win;
            let ip = build_tcp_segment(
                (self.http_ip, STREAM_PORT),
                (self.guest_ip, src_port),
                iss,
                self.stream.guest_seq,
                0x12,
                &[],
            );
            return vec![build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)];
        }
        if !self.stream.active || self.stream.src_port != src_port {
            self.stats.dropped += 1;
            return Vec::new();
        }
        let st = &mut self.stream;
        if ack {
            // Accept only acknowledgements of bytes actually sent.
            let acked = ackno.wrapping_sub(st.guest_ack);
            let sent = st.sim_seq.wrapping_sub(st.guest_ack);
            if acked <= sent {
                st.guest_ack = ackno;
            }
            st.guest_win = win;
        }
        let mut must_ack = false;
        if !payload.is_empty() {
            must_ack = true;
            if seq == st.guest_seq {
                if st.up_total + payload.len() > STREAM_UP_MAX {
                    st.active = false;
                    self.stats.dropped += 1;
                    let ip = build_tcp_segment(
                        (self.http_ip, STREAM_PORT),
                        (self.guest_ip, src_port),
                        self.stream.sim_seq,
                        self.stream.guest_seq,
                        0x14,
                        &[],
                    );
                    return vec![build_eth(self.guest_mac, GW_MAC, 0x0800, &ip)];
                }
                st.up.extend_from_slice(payload);
                st.up_total += payload.len();
                st.guest_seq = seq.wrapping_add(payload.len() as u32);
            }
        }
        if fin && seq.wrapping_add(payload.len() as u32) == st.guest_seq {
            st.guest_seq = st.guest_seq.wrapping_add(1);
            must_ack = true;
            if st.fin_sent {
                st.active = false;
            }
        }
        let mut out = self.stream_segments();
        if out.is_empty() && must_ack {
            let seq_out = self.stream.sim_seq;
            out.push(self.stream_segment(seq_out, 0x10, &[]));
        }
        out
    }
}

pub(super) fn encode_batch(replies: &[Vec<u8>]) -> Vec<u8> {
    let count = replies.len().min(2);
    let mut out =
        Vec::with_capacity(1 + replies[..count].iter().map(|r| 2 + r.len()).sum::<usize>());
    out.push(count as u8);
    for frame in &replies[..count] {
        out.extend_from_slice(&(frame.len() as u16).to_le_bytes());
        out.extend_from_slice(frame);
    }
    out
}

pub(super) fn parse_mac_hex(hex: &str) -> Result<[u8; 6]> {
    if hex.len() != 12 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid netsim MAC".into());
    }
    let mut mac = [0u8; 6];
    for (i, byte) in mac.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| "invalid MAC hex")?;
    }
    if (mac[0] & 0x03) != 0x02 || mac[3] == 0 || mac[3] == 255 {
        return Err("non-local virtual MAC rejected".into());
    }
    Ok(mac)
}

// One status datagram: flags, then any upstream ciphertext (bounded by STREAM_UP_MAX).
fn write_status(engine: &mut Engine) -> bool {
    let flags = engine.stream_status();
    let mut up = engine.take_upstream();
    let mut msg = Vec::with_capacity(1 + up.len());
    msg.push(flags);
    msg.extend_from_slice(&up);
    up.fill(0);
    // SAFETY: msg is initialized for its exact length.
    let ok = unsafe { libc::write(0, msg.as_ptr().cast(), msg.len()) } == msg.len() as isize;
    msg.fill(0);
    ok
}

/// Entrypoint for the isolated, seccomp-locked __secure-net-v1 process.
pub fn netsim_main(mac_hex: &str) -> Result<()> {
    let mac = parse_mac_hex(mac_hex)?;
    security::lock_net_sim()?;
    // Signal ready to controller on FD 0 after seccomp & negative probes succeed.
    // SAFETY: FD 0 is the verified connected UnixDatagram socket to controller.
    if unsafe { libc::write(0, b"R".as_ptr().cast(), 1) } != 1 {
        return Err("netsim ready signal failed".into());
    }
    let mut engine = Engine::new(mac);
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
        // Guest Ethernet frames have at least 14 bytes. Only the controller
        // can send this one-byte control message on the private socket.
        // Stream controls: 'T' target text, 'W' ciphertext chunk, 'E' upstream closed.
        // Each is answered with one status datagram only.
        if len == 1 && matches!(buf[0], b'T' | b'W' | b'E') {
            let mut data = vec![0u8; STREAM_CHUNK_MAX + 1];
            let ok = match buf[0] {
                b'E' => {
                    engine.close_down();
                    true
                }
                kind => {
                    // SAFETY: data is writable for its exact length.
                    let m = unsafe { libc::read(0, data.as_mut_ptr().cast(), data.len()) };
                    m > 0
                        && if kind == b'T' {
                            engine.set_target(&data[..m as usize]).is_ok()
                        } else {
                            engine.push_down(&data[..m as usize]).is_ok()
                        }
                }
            };
            data.fill(0);
            if !ok {
                return Err("invalid stream control".into());
            }
            if !write_status(&mut engine) {
                break;
            }
            continue;
        }
        let replies = engine.process(&buf[..len]);
        let batch = encode_batch(&replies);
        // SAFETY: batch is initialized for its exact length <= MAX_REPLY_BATCH.
        if unsafe { libc::write(0, batch.as_ptr().cast(), batch.len()) } != batch.len() as isize {
            break;
        }
        if engine.stream_enabled() && !write_status(&mut engine) {
            break;
        }
    }
    let s = engine.stats;
    let summary = format!(
        "NETSIM_STATS tx={} rx={} dns={} http={} icmp={} arp={} blocked_ext={} blocked_v6={} dropped={} flood={}\n",
        s.tx,
        s.rx,
        s.dns,
        s.http,
        s.icmp,
        s.arp,
        s.blocked_ext,
        s.blocked_v6,
        s.dropped,
        u8::from(s.flood)
    );
    // SAFETY: FD 1 is the verified summary pipe to controller; allowed by seccomp.
    let _ = unsafe { libc::write(1, summary.as_ptr().cast(), summary.len()) };
    Ok(())
}

fn parse_host_routes(table: &str) -> Vec<(u32, u32)> {
    let mut routes = Vec::new();
    for line in table.lines().skip(1) {
        let cols: Vec<_> = line.split_whitespace().collect();
        if cols.len() >= 8
            && let (Ok(dest), Ok(mask)) = (
                u32::from_str_radix(cols[1], 16),
                u32::from_str_radix(cols[7], 16),
            )
            && mask != 0
        {
            routes.push((
                u32::from_be_bytes(dest.to_le_bytes()),
                u32::from_be_bytes(mask.to_le_bytes()),
            ));
        }
    }
    routes
}

fn subnet_collides(octet: u8, routes: &[(u32, u32)]) -> bool {
    let candidate = u32::from_be_bytes([198, 18, octet, 0]);
    let cand_mask = 0xffff_ff00u32;
    routes.iter().any(|&(dest, mask)| {
        let shared = mask & cand_mask;
        (candidate & shared) == (dest & shared)
    })
}

pub fn pick_virtual_mac() -> Result<[u8; 6]> {
    let table = fs::read_to_string("/proc/net/route").map_err(|e| e.to_string())?;
    let routes = parse_host_routes(&table);
    let mut rnd = [0u8; 3];
    security::random_bytes(&mut rnd)?;
    let start = (rnd[0] % 254) + 1;
    for offset in 0..254u8 {
        let octet = ((u16::from(start) - 1 + u16::from(offset)) % 254 + 1) as u8;
        if !subnet_collides(octet, &routes) {
            return Ok([0x02, 0x56, 0x4d, octet, rnd[1], rnd[2]]);
        }
    }
    Err("all candidate mock-net subnets collide with host routes".into())
}

/// Stream status reported by the simulator after each exchange (download VM only).
#[derive(Default)]
pub(super) struct StreamStatus {
    pub upstream: Vec<u8>,
    pub room: bool,
}

impl Drop for StreamStatus {
    fn drop(&mut self) {
        self.upstream.fill(0);
    }
}

pub(super) struct NetSimClient {
    stream: std::cell::Cell<bool>,
    socket: UnixDatagram,
    child: Child,
    mac: [u8; 6],
    unit_name: String,
    group: PathBuf,
    finished: bool,
}

impl NetSimClient {
    pub(super) fn spawn(parent: &Path, id: &str) -> Result<Self> {
        let mac = pick_virtual_mac()?;
        let mac_hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
        let unit_name = format!("vm-netsim-{id}.scope");
        let group = parent.join(&unit_name);
        if group.exists() {
            return Err("netsim unit already exists".into());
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
            "RuntimeMaxSec=15s",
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
            "vm-netsim",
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
        .arg("/app/netsim")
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
            "/app/netsim",
            "__secure-net-v1",
            &mac_hex,
        ]);
        // Duplicate peer onto an OwnedFd so Command passes it cleanly as FD 0.
        // SAFETY: duplicating our live peer socket descriptor with CLOEXEC.
        let dup = unsafe { libc::fcntl(peer.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if dup < 0 {
            return Err("cannot duplicate netsim socket".into());
        }
        // SAFETY: dup is a fresh unique descriptor owned here.
        let peer_fd = unsafe { OwnedFd::from_raw_fd(dup) };
        drop(peer);
        cmd.stdin(Stdio::from(peer_fd))
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        security::arm_parent_death(&mut cmd);
        security::close_extra_fds(&mut cmd, None);
        let child = cmd.spawn().map_err(|e| e.to_string())?;
        let client = Self {
            stream: std::cell::Cell::new(false),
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
            .map_err(|_| "netsim failed startup attestation")?;
        if n != 1 || ready[0] != b'R' {
            return Err("invalid netsim ready byte".into());
        }
        // Externally attest netsim cgroup limits and seccomp/namespace isolation.
        attest_worker(&client.group)?.require_locked()?;
        for (file, expected) in [
            ("memory.max", security::NETSIM_MEMORY.to_string()),
            ("memory.swap.max", "0".into()),
            ("pids.max", "4".into()),
            ("cpu.max", "50000 100000".into()),
        ] {
            let actual = fs::read_to_string(client.group.join(file))
                .map_err(|e| format!("netsim {file}: {e}"))?;
            if actual.trim() != expected {
                return Err(format!("netsim {file} mismatch: {}", actual.trim()));
            }
        }
        client
            .socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .map_err(|e| e.to_string())?;
        Ok(client)
    }

    pub(super) fn mac(&self) -> &[u8; 6] {
        &self.mac
    }

    pub(super) fn streaming(&self) -> bool {
        self.stream.get()
    }

    /// Enable the ciphertext stream with the gateway's /tls-target answer.
    pub(super) fn provide_target(&self, target: &[u8]) -> Result<StreamStatus> {
        self.control(b'T', Some(target))
            .inspect(|_| self.stream.set(true))
    }

    pub(super) fn push_down(&self, data: &[u8]) -> Result<StreamStatus> {
        self.control(b'W', Some(data))
    }

    pub(super) fn close_down(&self) -> Result<StreamStatus> {
        self.control(b'E', None)
    }

    fn control(&self, kind: u8, data: Option<&[u8]>) -> Result<StreamStatus> {
        if data.is_some_and(|d| d.is_empty() || d.len() > STREAM_CHUNK_MAX) {
            return Err("invalid stream control size".into());
        }
        self.socket
            .send(&[kind])
            .map_err(|_| "stream control failed")?;
        if let Some(d) = data
            && self.socket.send(d).map_err(|_| "stream control failed")? != d.len()
        {
            return Err("short stream control".into());
        }
        self.read_status()
    }

    fn read_status(&self) -> Result<StreamStatus> {
        let mut raw = vec![0u8; 1 + STREAM_UP_MAX + 1];
        let n = self
            .socket
            .recv(&mut raw)
            .map_err(|_| "netsim status failed")?;
        if n == 0 || n > 1 + STREAM_UP_MAX || raw[0] & !(STATUS_UP | STATUS_ROOM) != 0 {
            return Err("invalid netsim status".into());
        }
        if (raw[0] & STATUS_UP != 0) != (n > 1) {
            return Err("inconsistent netsim status".into());
        }
        let status = StreamStatus {
            upstream: raw[1..n].to_vec(),
            room: raw[0] & STATUS_ROOM != 0,
        };
        raw.fill(0);
        Ok(status)
    }

    pub(super) fn exchange_stream(&self, frame: &[u8]) -> Result<(Vec<u8>, StreamStatus)> {
        if !(MIN_ETH..=MAX_ETH).contains(&frame.len()) {
            return Ok((vec![b'N', 0], StreamStatus::default()));
        }
        self.socket
            .send(frame)
            .map_err(|_| "netsim TX forward failed")?;
        let mut raw = vec![0u8; MAX_REPLY_BATCH + 1];
        let n = self
            .socket
            .recv(&mut raw)
            .map_err(|_| "netsim RX reply failed")?;
        if n == 0 || n > MAX_REPLY_BATCH {
            return Err("invalid netsim batch length".into());
        }
        let mut out = Vec::with_capacity(1 + n);
        out.push(b'N');
        out.extend_from_slice(&raw[..n]);
        let status = if self.stream.get() {
            self.read_status()?
        } else {
            StreamStatus::default()
        };
        Ok((out, status))
    }

    fn kill_scope(&self) -> Result<()> {
        if !group_empty(&self.group)? && fs::write(self.group.join("cgroup.kill"), b"1").is_err() {
            helper_status(&["kill", "--kill-whom=all", "--signal=KILL", &self.unit_name])?;
        }
        let start = Instant::now();
        while !group_empty(&self.group)? {
            if start.elapsed() > Duration::from_secs(2) {
                return Err("netsim disposal unconfirmed".into());
            }
            sleep(Duration::from_millis(10));
        }
        let _ = helper_status(&["reset-failed", &self.unit_name]);
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<NetStats> {
        self.finished = true;
        let peak = fs::read_to_string(self.group.join("memory.peak"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let _ = self.socket.send(b"Q");
        let mut stdout = self.child.stdout.take();
        if let Some(ref f) = stdout {
            security::nonblocking(f.as_raw_fd())?;
        }
        let mut raw_out = Vec::new();
        let start = Instant::now();
        let status = loop {
            if let Some(ref mut f) = stdout {
                read_bytes(f, &mut raw_out, 512)?;
            }
            if let Some(s) = self.child.try_wait().map_err(|e| e.to_string())? {
                if let Some(ref mut f) = stdout {
                    read_bytes(f, &mut raw_out, 512)?;
                }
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
            return Err("netsim process did not exit cleanly".into());
        }
        let out = std::str::from_utf8(&raw_out).map_err(|_| "invalid NETSIM_STATS encoding")?;
        let mut stats = parse_stats(out)?;
        stats.peak_bytes = peak;
        Ok(stats)
    }
}

impl Drop for NetSimClient {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.socket.send(b"Q");
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = self.kill_scope();
        }
    }
}

fn parse_stats(line: &str) -> Result<NetStats> {
    let rest = line
        .trim()
        .strip_prefix("NETSIM_STATS ")
        .ok_or("missing NETSIM_STATS")?;
    let mut s = NetStats::default();
    let mut mask = 0u32;
    for part in rest.split(' ') {
        let (k, v) = part.split_once('=').ok_or("bad NETSIM_STATS field")?;
        let val: u32 = v.parse().map_err(|_| "bad NETSIM_STATS int")?;
        let bit = match k {
            "tx" => {
                s.tx = val;
                0
            }
            "rx" => {
                s.rx = val;
                1
            }
            "dns" => {
                s.dns = val;
                2
            }
            "http" => {
                s.http = val;
                3
            }
            "icmp" => {
                s.icmp = val;
                4
            }
            "arp" => {
                s.arp = val;
                5
            }
            "blocked_ext" => {
                s.blocked_ext = val;
                6
            }
            "blocked_v6" => {
                s.blocked_v6 = val;
                7
            }
            "dropped" => {
                s.dropped = val;
                8
            }
            "flood" => {
                s.flood = val != 0;
                9
            }
            _ => return Err("unknown NETSIM_STATS key".into()),
        };
        if (mask & (1 << bit)) != 0 {
            return Err("duplicate NETSIM_STATS key".into());
        }
        mask |= 1 << bit;
    }
    if mask != (1 << 10) - 1 {
        return Err("incomplete NETSIM_STATS".into());
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_udp_frame(
        mac: [u8; 6],
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        data: &[u8],
    ) -> Vec<u8> {
        let mut udp = Vec::new();
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(data);
        let csum = l4_checksum(src, dst, 17, &udp);
        udp[6..8].copy_from_slice(&csum.to_be_bytes());
        build_eth(GW_MAC, mac, 0x0800, &build_ipv4(src, dst, 17, &udp))
    }

    #[test]
    fn mock_arp_dns_http_and_external_blocking() {
        let mac = [0x02, 0x56, 0x4d, 42, 0xaa, 0xbb];
        let mut eng = Engine::new(mac);
        let guest_ip = [198, 18, 42, 2];
        let gw_ip = [198, 18, 42, 1];
        let http_ip = [198, 18, 42, 10];

        // 1. ARP request for gateway
        let mut arp = [0u8; 28];
        arp[0..8].copy_from_slice(&[0, 1, 0x08, 0x00, 6, 4, 0, 1]);
        arp[8..14].copy_from_slice(&mac);
        arp[14..18].copy_from_slice(&guest_ip);
        arp[24..28].copy_from_slice(&gw_ip);
        let r = eng.process(&build_eth([0xff; 6], mac, 0x0806, &arp));
        assert_eq!(r.len(), 1);
        assert_eq!(eng.stats.arp, 1);

        // 2. DNS A query for example.test -> resolves to http_ip
        let mut dns = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        dns.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
        let r = eng.process(&make_udp_frame(mac, guest_ip, gw_ip, 50000, 53, &dns));
        assert_eq!(r.len(), 1);
        assert_eq!(&r[0][r[0].len() - 4..], &http_ip);
        assert_eq!(eng.stats.dns, 1);

        // 3. TCP SYN + HTTP GET to mock http_ip:80
        let syn = build_eth(
            GW_MAC,
            mac,
            0x0800,
            &build_tcp_segment((guest_ip, 40000), (http_ip, 80), 100, 0, 0x02, &[]),
        );
        let r = eng.process(&syn);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0][14 + 20 + 13], 0x12); // SYN+ACK

        let req = b"GET / HTTP/1.0\r\nHost: example.test\r\n\r\n";
        let get = build_eth(
            GW_MAC,
            mac,
            0x0800,
            &build_tcp_segment(
                (guest_ip, 40000),
                (http_ip, 80),
                101,
                0x1000_0001,
                0x18,
                req,
            ),
        );
        let r = eng.process(&get);
        assert_eq!(r.len(), 1);
        assert!(r[0].windows(19).any(|w| w == b"MY_VM_MOCK_HTTP_OK\n"));
        assert_eq!(eng.stats.http, 1);

        // 4. External TCP SYN (1.1.1.1:80) -> RST + blocked_ext
        let ext = build_eth(
            GW_MAC,
            mac,
            0x0800,
            &build_tcp_segment((guest_ip, 40001), ([1, 1, 1, 1], 80), 1, 0, 0x02, &[]),
        );
        let r = eng.process(&ext);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0][14 + 20 + 13], 0x14); // RST+ACK
        assert_eq!(eng.stats.blocked_ext, 1);

        // 5. IPv6 EtherType -> dropped + blocked_v6
        let v6 = build_eth(GW_MAC, mac, 0x86dd, &[0x60; 40]);
        assert!(eng.process(&v6).is_empty());
        assert_eq!(eng.stats.blocked_v6, 1);
    }

    #[test]
    fn rejects_truncated_oversize_and_flood_frames_and_host_route_collisions() {
        let mac = [0x02, 0x56, 0x4d, 77, 0x01, 0x02];
        let mut eng = Engine::new(mac);
        assert!(eng.process(&[]).is_empty());
        assert!(eng.process(&[0u8; 13]).is_empty());
        assert!(eng.process(&[0u8; 1515]).is_empty());
        assert_eq!(eng.stats.dropped, 3);

        let dummy = build_eth(GW_MAC, mac, 0x86dd, &[0; 40]);
        for _ in 0..140 {
            eng.process(&dummy);
        }
        assert!(eng.stats.flood);
        assert_eq!(eng.stats.tx, MAX_TX_FRAMES);

        // Route collision check: 198.18.10.0/24 in /proc/net/route format (LE hex)
        let routes = parse_host_routes(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\neth0\t000A12C6\t00000000\t0001\t0\t0\t0\t00FFFFFF\n",
        );
        assert!(subnet_collides(10, &routes));
        assert!(!subnet_collides(11, &routes));
    }

    fn run_fuzz_mock_net(
        mut seed: u64,
        limit: Option<usize>,
        budget: Option<std::time::Duration>,
    ) -> u64 {
        let mac = [0x02, 0x56, 0x4d, 42, 0x11, 0x22];
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut frame = Vec::with_capacity(1600);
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
            let mut eng = Engine::new(mac);
            let len = match iters % 8 {
                0 => (next() % 20) as usize,
                1 => 14 + (next() % 48) as usize,
                2 => 54 + (next() % 120) as usize,
                3 => 1510 + (next() % 12) as usize,
                _ => (next() % 260) as usize,
            };
            frame.clear();
            for _ in 0..len {
                frame.push((next() & 0xff) as u8);
            }
            if len >= 14 {
                match iters % 5 {
                    0 => frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes()),
                    1 => frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes()),
                    2 => frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes()),
                    _ => {}
                }
            }
            if len >= 34 && frame[12..14] == [0x08, 0x00] {
                frame[14] = 0x45;
                frame[23] = match iters % 3 {
                    0 => 1,
                    1 => 6,
                    _ => 17,
                };
            }
            let replies = eng.process(&frame);
            for r in &replies {
                assert!(r.len() <= MAX_ETH);
                assert!(r.len() >= MIN_ETH);
            }
            iters += 1;
        }
        iters
    }

    fn tcp_payload(frame: &[u8]) -> (u32, u32, u8, Vec<u8>) {
        let ip = &frame[14..];
        let ihl = usize::from(ip[0] & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        let tcp = &ip[ihl..total];
        let doff = usize::from(tcp[12] >> 4) * 4;
        (
            u32::from_be_bytes(tcp[4..8].try_into().unwrap()),
            u32::from_be_bytes(tcp[8..12].try_into().unwrap()),
            tcp[13],
            tcp[doff..].to_vec(),
        )
    }

    #[test]
    fn ciphertext_stream_relay_bounds_and_order() {
        let mac = [0x02, 0x56, 0x4d, 7, 1, 2];
        let mut eng = Engine::new(mac);
        let guest = [198, 18, 7, 2];
        let http = [198, 18, 7, 10];
        let seg = |seq: u32, ack: u32, flags: u8, data: &[u8]| {
            build_eth(
                GW_MAC,
                mac,
                0x0800,
                &build_tcp_segment((guest, 40000), (http, 443), seq, ack, flags, data),
            )
        };
        // Without a target, port 443 is refused like any other port.
        let r = eng.process(&seg(10, 0, 0x02, &[]));
        assert_eq!(tcp_payload(&r[0]).2, 0x14);
        assert!(eng.set_target(b"1797437256\nexample.org\n/x\n00\n").is_ok());
        assert!(eng.set_target(b"again").is_err(), "target is set once");
        // /tls-target is served exactly once over the plain mock HTTP flow.
        let r = eng.process(&build_eth(
            GW_MAC,
            mac,
            0x0800,
            &build_tcp_segment((guest, 40001), (http, 80), 50, 0, 0x02, &[]),
        ));
        let (iss, _, _, _) = tcp_payload(&r[0]);
        let r = eng.process(&build_eth(
            GW_MAC,
            mac,
            0x0800,
            &build_tcp_segment((guest, 40001), (http, 80), 51, iss + 1, 0x18, TARGET_GET),
        ));
        assert!(tcp_payload(&r[0]).3.ends_with(b"example.org\n/x\n00\n"));

        let r = eng.process(&seg(100, 0, 0x02, &[]));
        let (iss, ack, flags, _) = tcp_payload(&r[0]);
        assert_eq!((ack, flags), (101, 0x12));
        // Guest ciphertext is ACKed and handed upstream verbatim.
        let r = eng.process(&seg(101, iss + 1, 0x18, b"client-hello"));
        assert_eq!(tcp_payload(&r[0]).1, 113);
        assert_eq!(eng.take_upstream(), b"client-hello");
        // An out-of-order segment is not forwarded.
        eng.process(&seg(500, iss + 1, 0x18, b"bogus"));
        assert!(eng.take_upstream().is_empty());
        // Downstream bytes are re-segmented, two per reply, in order.
        let data: Vec<u8> = (0..4000u32).map(|i| i as u8).collect();
        eng.push_down(&data).unwrap();
        assert!(eng.push_down(&vec![0; STREAM_CHUNK_MAX + 1]).is_err());
        let mut got = Vec::new();
        let mut next = iss + 1;
        for _ in 0..4 {
            let r = eng.process(&seg(113, next, 0x10, &[]));
            for f in &r {
                let (seq, _, _, p) = tcp_payload(f);
                assert_eq!(seq, next);
                next += p.len() as u32;
                got.extend_from_slice(&p);
            }
        }
        assert_eq!(got, data);
        eng.close_down();
        let r = eng.process(&seg(113, next, 0x10, &[]));
        assert_eq!(tcp_payload(&r[0]).2, 0x11, "FIN after the queue drains");
        assert!(eng.push_down(b"late").is_err());
        // A second connection is refused.
        assert!(eng.process(&seg(900, 0, 0x02, &[])).is_empty());
        // The upstream budget is enforced with a reset.
        let mut big = Engine::new(mac);
        big.set_target(b"t").unwrap();
        let r = big.process(&seg(1, 0, 0x02, &[]));
        let (iss, _, _, _) = tcp_payload(&r[0]);
        let chunk = vec![7u8; 1400];
        let mut seq = 2u32;
        let mut reset = false;
        for _ in 0..60 {
            let r = big.process(&seg(seq, iss + 1, 0x18, &chunk));
            seq += 1400;
            if r.first().is_some_and(|f| tcp_payload(f).2 == 0x14) {
                reset = true;
                break;
            }
        }
        assert!(reset);
    }

    #[test]
    fn fuzz_mock_net_ethernet_and_protocols() {
        run_fuzz_mock_net(0x51a7_9921_3344_5566, Some(20_000), None);
    }

    #[test]
    #[ignore]
    fn fuzz_long_mock_net_ethernet_and_protocols() {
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
        let iters = run_fuzz_mock_net(seed, None, Some(budget));
        let elapsed = started.elapsed().as_secs_f64();
        println!(
            "[fuzz-long] target=netsim_protocols seed=0x{seed:016x} iters={iters} elapsed={elapsed:.2}s rate={:.0}/s",
            iters as f64 / elapsed.max(1e-6)
        );
    }
}
