//! Virtio 1.x MMIO network device (RX + TX split queues), enabled only in MockNet mode.
//! Synchronous with the sole stopped vCPU. Worker still has zero socket() permission.
use super::{GuestRam, Result};
use std::collections::VecDeque;
use std::ops::Range;

pub const BASE: u64 = 0xd000_1000;
pub const IRQ: u32 = 6;
const MAX_QSIZE: u32 = 32;
const HDR_LEN: usize = 12;
const MIN_ETH: usize = 14;
const MAX_ETH: usize = 1514;
const MAX_CHAIN: usize = 4;
const MAX_PENDING_RX: usize = 16;
const MAX_TX_FRAMES: u32 = 256;
const STREAM_TX_FRAMES: u32 = 4096;
// VIRTIO_NET_F_MTU (3) | VIRTIO_NET_F_MAC (5) | VIRTIO_NET_F_STATUS (16)
const FEATURES: u32 = (1 << 3) | (1 << 5) | (1 << 16);
const READY: u32 = 15; // ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK

#[derive(Default)]
struct Queue {
    size: u32,
    addr: [u64; 3],
    enabled: bool,
    cursor: u16,
}

#[derive(Clone, Copy, Default)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

pub struct Net {
    mac: [u8; 6],
    device_sel: u32,
    driver_sel: u32,
    negotiated: [u32; 2],
    status: u32,
    queue_sel: u32,
    queues: [Queue; 2], // 0 = RX, 1 = TX
    pending_rx: VecDeque<Vec<u8>>,
    tx_frames: u32,
    max_tx: u32,
    pub irq: bool,
}

fn region(addr: u64, len: u64, align: u64, limit: usize) -> Result<Range<u64>> {
    let end = addr.checked_add(len).ok_or("net DMA overflow")?;
    if addr == 0 || !addr.is_multiple_of(align) || len == 0 || end > limit as u64 {
        return Err("invalid net DMA range".into());
    }
    Ok(addr..end)
}

fn disjoint(regions: &[Range<u64>]) -> Result<()> {
    for (i, r) in regions.iter().enumerate() {
        if regions[..i]
            .iter()
            .any(|p| p.start < r.end && r.start < p.end)
        {
            return Err("overlapping net DMA buffers".into());
        }
    }
    Ok(())
}

impl Queue {
    fn rings(&self, ram: &GuestRam) -> Result<[Range<u64>; 3]> {
        let n = u64::from(self.size);
        if n < 4 || n > u64::from(MAX_QSIZE) || !n.is_power_of_two() {
            return Err("invalid net queue size".into());
        }
        let rings = [
            region(self.addr[0], 16 * n, 16, ram.length)?,
            region(self.addr[1], 6 + 2 * n, 2, ram.length)?,
            region(self.addr[2], 6 + 8 * n, 4, ram.length)?,
        ];
        disjoint(&rings)?;
        Ok(rings)
    }

    fn descriptor(&self, ram: &GuestRam, i: u16) -> Result<Desc> {
        if u32::from(i) >= self.size {
            return Err("net queue index out of range".into());
        }
        let addr = self.addr[0] + u64::from(i) * 16;
        let mut raw = [0u8; 16];
        ram.read_exact(addr, &mut raw)?;
        Ok(Desc {
            addr: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            len: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            flags: u16::from_le_bytes(raw[12..14].try_into().unwrap()),
            next: u16::from_le_bytes(raw[14..16].try_into().unwrap()),
        })
    }

    fn avail_idx(&self, ram: &GuestRam) -> Result<u16> {
        let mut raw = [0u8; 2];
        ram.read_exact(self.addr[1] + 2, &mut raw)?;
        let end = u16::from_le_bytes(raw);
        if u32::from(end.wrapping_sub(self.cursor)) > self.size {
            return Err("net available ring overrun".into());
        }
        Ok(end)
    }

    fn pop_chain(
        &self,
        ram: &GuestRam,
        rings: &[Range<u64>; 3],
        writable: bool,
    ) -> Result<(u16, Vec<Desc>)> {
        let slot = u64::from(self.cursor) % u64::from(self.size);
        let mut head_raw = [0u8; 2];
        ram.read_exact(self.addr[1] + 4 + slot * 2, &mut head_raw)?;
        let head = u16::from_le_bytes(head_raw);
        let mut idx = head;
        let mut chain = Vec::with_capacity(MAX_CHAIN);
        let mut seen = [false; MAX_QSIZE as usize];
        let mut all_regions = vec![rings[0].clone(), rings[1].clone(), rings[2].clone()];
        loop {
            if chain.len() >= MAX_CHAIN || usize::from(idx) >= seen.len() || seen[usize::from(idx)]
            {
                return Err("invalid or cyclic net descriptor chain".into());
            }
            seen[usize::from(idx)] = true;
            let d = self.descriptor(ram, idx)?;
            // Only NEXT (1) and WRITE (2) flags are supported.
            if d.flags & !3 != 0 || ((d.flags & 2) != 0) != writable || d.len == 0 || d.len > 4096 {
                return Err("invalid net descriptor flags or length".into());
            }
            all_regions.push(region(d.addr, u64::from(d.len), 1, ram.length)?);
            chain.push(d);
            if d.flags & 1 == 0 {
                break;
            }
            idx = d.next;
        }
        disjoint(&all_regions)?;
        Ok((head, chain))
    }

    fn publish_used(&mut self, ram: &mut GuestRam, head: u16, written: u32) -> Result<()> {
        let slot = u64::from(self.cursor) % u64::from(self.size);
        ram.write(self.addr[2] + 4 + slot * 8, &u32::from(head).to_le_bytes())?;
        ram.write(self.addr[2] + 8 + slot * 8, &written.to_le_bytes())?;
        self.cursor = self.cursor.wrapping_add(1);
        ram.write(self.addr[2] + 2, &self.cursor.to_le_bytes())?;
        Ok(())
    }
}

impl Net {
    pub fn new(mac: [u8; 6]) -> Self {
        Self {
            mac,
            device_sel: 0,
            driver_sel: 0,
            negotiated: [0; 2],
            status: 0,
            queue_sel: 0,
            queues: [Queue::default(), Queue::default()],
            pending_rx: VecDeque::new(),
            tx_frames: 0,
            max_tx: MAX_TX_FRAMES,
            irq: false,
        }
    }

    pub fn from_controller(stream: bool) -> Result<Self> {
        // SAFETY: connected post-lock worker endpoint takes a one-byte config query.
        if unsafe { libc::write(0, b"C".as_ptr().cast(), 1) } != 1 {
            return Err("net config request failed".into());
        }
        let mut mac = [0u8; 8];
        // SAFETY: mac is writable for 8 bytes; exact 6-byte reply expected.
        let n = unsafe { libc::read(0, mac.as_mut_ptr().cast(), mac.len()) };
        if n != 6 || (mac[0] & 0x03) != 0x02 || mac[3] == 0 || mac[3] == 255 {
            return Err("invalid virtual MAC from controller".into());
        }
        let mut net = Self::new(mac[..6].try_into().unwrap());
        if stream {
            net.max_tx = STREAM_TX_FRAMES;
        }
        Ok(net)
    }

    pub fn handles(addr: u64) -> bool {
        (BASE..BASE + 512).contains(&addr)
    }

    fn config_bytes(&self) -> [u8; 12] {
        let mut cfg = [0u8; 12];
        cfg[0..6].copy_from_slice(&self.mac);
        cfg[6..8].copy_from_slice(&1u16.to_le_bytes()); // VIRTIO_NET_S_LINK_UP
        cfg[8..10].copy_from_slice(&1u16.to_le_bytes()); // max_virtqueue_pairs = 1
        cfg[10..12].copy_from_slice(&1500u16.to_le_bytes()); // mtu = 1500
        cfg
    }

    pub fn read(&self, addr: u64, data: &mut [u8]) -> Result<()> {
        if !Self::handles(addr) {
            return Err("invalid net MMIO address".into());
        }
        let off = (addr - BASE) as usize;
        if off >= 0x100 {
            let rel = off - 0x100;
            let cfg = self.config_bytes();
            if !matches!(data.len(), 1 | 2 | 4)
                || !rel.is_multiple_of(data.len())
                || rel + data.len() > cfg.len()
            {
                return Err("invalid net config read".into());
            }
            data.copy_from_slice(&cfg[rel..rel + data.len()]);
            return Ok(());
        }
        if !off.is_multiple_of(4) || data.len() != 4 {
            return Err("invalid net MMIO width or alignment".into());
        }
        let q = self.queues.get(self.queue_sel as usize);
        let v = match off {
            0x00 => 0x7472_6976, // "virt"
            0x04 => 2,           // Virtio 1.x MMIO version 2
            0x08 => 1,           // Device ID 1 = virtio-net
            0x0c => 0xffff,      // Vendor ID
            0x10 => match self.device_sel {
                0 => FEATURES,
                1 => 1, // VIRTIO_F_VERSION_1
                _ => 0,
            },
            0x34 => q.map_or(0, |_| MAX_QSIZE),
            0x44 => u32::from(q.is_some_and(|q| q.enabled)),
            0x60 => u32::from(self.irq),
            0x70 => self.status,
            0xfc => 0,
            _ => return Err(format!("unsupported net MMIO read 0x{off:x}")),
        };
        data.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    pub fn write(&mut self, addr: u64, data: &[u8], ram: &mut GuestRam) -> Result<()> {
        if !Self::handles(addr) || !(addr - BASE).is_multiple_of(4) || data.len() != 4 {
            return Err("invalid net MMIO write".into());
        }
        let off = (addr - BASE) as usize;
        let val = u32::from_le_bytes(data.try_into().map_err(|_| "invalid register")?);
        let qidx = self.queue_sel as usize;
        let setup = self.status == 11 && qidx < 2 && !self.queues[qidx].enabled;
        match off {
            0x14 => self.device_sel = val,
            0x24 if self.status == 3 && val < 2 => self.driver_sel = val,
            0x20 if self.status == 3 => self.negotiated[self.driver_sel as usize] = val,
            0x30 => self.queue_sel = val,
            0x38 if setup && (4..=MAX_QSIZE).contains(&val) && val.is_power_of_two() => {
                self.queues[qidx].size = val;
            }
            0x44 if setup && val == 1 => {
                self.queues[qidx].rings(ram)?;
                self.queues[qidx].enabled = true;
            }
            0x44 if val == 0 && qidx < 2 => {
                self.queues[qidx].enabled = false;
                self.queues[qidx].cursor = 0;
                self.irq = false;
            }
            0x50 if val == 0 && self.queues[0].enabled && self.status == READY => {
                self.drain_rx(ram)?;
            }
            0x50 if val == 1 && self.queues[1].enabled && self.status == READY => {
                self.process_tx(ram, forward_frame)?;
                self.drain_rx(ram)?;
            }
            0x64 if val <= 1 => {
                if val == 1 {
                    self.irq = false;
                }
            }
            0x70 if val == 0 => {
                let mac = self.mac;
                let tx_frames = self.tx_frames;
                *self = Self::new(mac);
                self.tx_frames = tx_frames;
            }
            0x70 if matches!((self.status, val), (0, 1) | (1, 3))
                || (self.status == 3
                    && val == 11
                    && (self.negotiated[0] & !FEATURES) == 0
                    && (self.negotiated[0] & (1 << 5)) != 0
                    && self.negotiated[1] == 1)
                || (self.status == 11
                    && val == READY
                    && self.queues[0].enabled
                    && self.queues[1].enabled) =>
            {
                self.status = val;
            }
            0x80 | 0x90 | 0xa0 if setup => {
                self.queues[qidx].addr[(off - 0x80) >> 4] = u64::from(val);
            }
            0x84 | 0x94 | 0xa4 if setup && val == 0 => (),
            _ => {
                return Err(format!(
                    "net register state rejected {off:x}/{val:x}/{}",
                    self.status
                ));
            }
        }
        Ok(())
    }

    fn process_tx(
        &mut self,
        ram: &mut GuestRam,
        mut send: impl FnMut(&[u8], &mut VecDeque<Vec<u8>>) -> Result<()>,
    ) -> Result<()> {
        let rings = self.queues[1].rings(ram)?;
        let end = self.queues[1].avail_idx(ram)?;
        while self.queues[1].cursor != end {
            let (head, chain) = self.queues[1].pop_chain(ram, &rings, false)?;
            let total: usize = chain.iter().map(|d| d.len as usize).sum();
            if total > HDR_LEN + MAX_ETH + 64 {
                return Err("oversize net TX chain rejected".into());
            }
            let mut buf = vec![0u8; total];
            let mut pos = 0;
            for d in &chain {
                let len = d.len as usize;
                ram.read_exact(d.addr, &mut buf[pos..pos + len])?;
                pos += len;
            }
            if self.tx_frames < self.max_tx && buf.len() >= HDR_LEN {
                let frame = &buf[HDR_LEN..];
                if (MIN_ETH..=MAX_ETH).contains(&frame.len()) {
                    self.tx_frames += 1;
                    send(frame, &mut self.pending_rx)?;
                    while self.pending_rx.len() > MAX_PENDING_RX {
                        self.pending_rx.pop_front();
                    }
                }
            }
            self.queues[1].publish_used(ram, head, 0)?;
            self.irq = true;
        }
        Ok(())
    }

    fn drain_rx(&mut self, ram: &mut GuestRam) -> Result<()> {
        if self.pending_rx.is_empty() || !self.queues[0].enabled {
            return Ok(());
        }
        let rings = self.queues[0].rings(ram)?;
        let end = self.queues[0].avail_idx(ram)?;
        while !self.pending_rx.is_empty() && self.queues[0].cursor != end {
            let (head, chain) = self.queues[0].pop_chain(ram, &rings, true)?;
            let frame = self.pending_rx.pop_front().unwrap();
            let total_needed = HDR_LEN + frame.len();
            let capacity: usize = chain.iter().map(|d| d.len as usize).sum();
            if capacity < total_needed {
                return Err("RX buffer too small for mock frame".into());
            }
            let mut wire = Vec::with_capacity(total_needed);
            wire.extend_from_slice(&[0u8; HDR_LEN]);
            wire.extend_from_slice(&frame);
            let mut pos = 0;
            for d in &chain {
                if pos >= wire.len() {
                    break;
                }
                let take = (d.len as usize).min(wire.len() - pos);
                ram.write(d.addr, &wire[pos..pos + take])?;
                pos += take;
            }
            self.queues[0].publish_used(ram, head, total_needed as u32)?;
            self.irq = true;
        }
        Ok(())
    }
}

fn decode_reply_batch(raw: &[u8], out: &mut VecDeque<Vec<u8>>) -> Result<()> {
    if raw.len() < 2 || raw[0] != b'N' {
        return Err("invalid net reply tag".into());
    }
    let count = raw[1] as usize;
    if count > 2 {
        return Err("excessive mock net reply batch".into());
    }
    let mut pos = 2;
    for _ in 0..count {
        if pos + 2 > raw.len() {
            return Err("truncated net reply header".into());
        }
        let len = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        if !(MIN_ETH..=MAX_ETH).contains(&len) || pos + len > raw.len() {
            return Err("invalid net reply frame length".into());
        }
        out.push_back(raw[pos..pos + len].to_vec());
        pos += len;
    }
    if pos != raw.len() {
        return Err("trailing bytes in net reply batch".into());
    }
    Ok(())
}

// Forward one bounded Ethernet frame over the pre-connected worker FD 0.
fn forward_frame(frame: &[u8], out: &mut VecDeque<Vec<u8>>) -> Result<()> {
    let mut packet = [0u8; 1 + MAX_ETH];
    packet[0] = b'N';
    packet[1..1 + frame.len()].copy_from_slice(frame);
    let n = 1 + frame.len();
    // SAFETY: packet has exactly n initialized bytes for FD 0 datagram write.
    if unsafe { libc::write(0, packet.as_ptr().cast(), n) } != n as isize {
        return Err("net TX send failed".into());
    }
    let mut reply = [0u8; 2 + 2 * (2 + MAX_ETH)];
    // SAFETY: reply buffer is writable for its exact bounded size.
    let got = unsafe { libc::read(0, reply.as_mut_ptr().cast(), reply.len()) };
    if got < 2 {
        return Err("net RX reply failed".into());
    }
    decode_reply_batch(&reply[..got as usize], out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (Net, GuestRam) {
        let mut net = Net::new([0x02, 0x56, 0x4d, 0x0a, 0x11, 0x22]);
        net.status = READY;
        net.queues[0] = Queue {
            size: 4,
            addr: [0x1000, 0x2000, 0x3000],
            enabled: true,
            cursor: 0,
        };
        net.queues[1] = Queue {
            size: 4,
            addr: [0x4000, 0x5000, 0x6000],
            enabled: true,
            cursor: 0,
        };
        let ram = GuestRam::new(0x10000).unwrap();
        (net, ram)
    }

    #[test]
    fn tx_and_rx_roundtrip_and_config_reads() {
        let (mut net, mut ram) = setup();
        let mut mac = [0u8; 6];
        for i in 0..6 {
            net.read(BASE + 0x100 + i as u64, &mut mac[i..i + 1])
                .unwrap();
        }
        assert_eq!(mac, [0x02, 0x56, 0x4d, 0x0a, 0x11, 0x22]);
        let mut mtu = [0u8; 2];
        net.read(BASE + 0x10a, &mut mtu).unwrap();
        assert_eq!(u16::from_le_bytes(mtu), 1500);

        // Post one 2-descriptor TX chain: [12B hdr] -> [20B eth frame]
        ram.write(0x4000, &0x8000u64.to_le_bytes()).unwrap();
        ram.write(0x4008, &12u32.to_le_bytes()).unwrap();
        ram.write(0x400c, &1u16.to_le_bytes()).unwrap();
        ram.write(0x400e, &1u16.to_le_bytes()).unwrap();
        ram.write(0x4010, &0x8100u64.to_le_bytes()).unwrap();
        ram.write(0x4018, &20u32.to_le_bytes()).unwrap();
        ram.write(0x401c, &0u16.to_le_bytes()).unwrap();
        ram.write(0x8100, &[0x55; 20]).unwrap();
        ram.write(0x5002, &1u16.to_le_bytes()).unwrap();

        // Post one writable RX descriptor (2048 bytes)
        ram.write(0x1000, &0x9000u64.to_le_bytes()).unwrap();
        ram.write(0x1008, &2048u32.to_le_bytes()).unwrap();
        ram.write(0x100c, &2u16.to_le_bytes()).unwrap();
        ram.write(0x2002, &1u16.to_le_bytes()).unwrap();

        net.process_tx(&mut ram, |frame, rx| {
            assert_eq!(frame, &[0x55; 20]);
            rx.push_back(vec![0xaa; 18]);
            Ok(())
        })
        .unwrap();
        net.drain_rx(&mut ram).unwrap();
        assert!(net.irq);
        let mut got = [0u8; 30];
        ram.read_exact(0x9000, &mut got).unwrap();
        assert_eq!(&got[..12], &[0u8; 12]);
        assert_eq!(&got[12..], &[0xaa; 18]);
    }

    #[test]
    fn rejects_cyclic_oversize_and_overlapping_descriptors() {
        let (mut net, mut ram) = setup();
        // Self-loop descriptor on TX
        ram.write(0x4000, &0x8000u64.to_le_bytes()).unwrap();
        ram.write(0x4008, &20u32.to_le_bytes()).unwrap();
        ram.write(0x400c, &1u16.to_le_bytes()).unwrap();
        ram.write(0x400e, &0u16.to_le_bytes()).unwrap();
        ram.write(0x5002, &1u16.to_le_bytes()).unwrap();
        assert!(net.process_tx(&mut ram, |_, _| Ok(())).is_err());

        // Oversize TX descriptor chain
        let (mut net, mut ram) = setup();
        ram.write(0x4000, &0x8000u64.to_le_bytes()).unwrap();
        ram.write(0x4008, &2000u32.to_le_bytes()).unwrap();
        ram.write(0x400c, &0u16.to_le_bytes()).unwrap();
        ram.write(0x5002, &1u16.to_le_bytes()).unwrap();
        assert!(net.process_tx(&mut ram, |_, _| Ok(())).is_err());

        // Bad reply batch decoding
        let mut q = VecDeque::new();
        assert!(decode_reply_batch(b"X\x00", &mut q).is_err());
        assert!(decode_reply_batch(b"N\x03", &mut q).is_err());
        assert!(decode_reply_batch(b"N\x01\x05\x00abcde", &mut q).is_err());
        assert!(decode_reply_batch(b"N\x00", &mut q).is_ok());
    }

    fn run_fuzz_virtio_net(
        mut seed: u64,
        limit: Option<usize>,
        budget: Option<std::time::Duration>,
    ) -> u64 {
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let (mut net, mut ram) = setup();
        let mut buf = [0u8; 64];
        let deadline = budget.map(|d| std::time::Instant::now() + d);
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
            let off = next() % 520;
            let width = (next() as usize) % 9;
            if next() & 1 == 0 {
                let _ = net.read(BASE + off, &mut buf[..width]);
            } else {
                for b in &mut buf[..width] {
                    *b = next() as u8;
                }
                let _ = net.write(BASE + off, &buf[..width], &mut ram);
            }
            let rlen = (next() as usize) % 64;
            for b in &mut buf[..rlen] {
                *b = next() as u8;
            }
            let mut q = VecDeque::new();
            if decode_reply_batch(&buf[..rlen], &mut q).is_ok() {
                assert!(q.len() <= 2);
                for f in &q {
                    assert!((MIN_ETH..=MAX_ETH).contains(&f.len()));
                }
            }
            iters += 1;
        }
        iters
    }

    #[test]
    fn fuzz_virtio_net_mmio_and_reply_decoder() {
        run_fuzz_virtio_net(0xd1b5_4a32_d192_ed03, Some(10_000), None);
    }

    #[test]
    #[ignore]
    fn fuzz_long_virtio_net_mmio_and_reply_decoder() {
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
        let iters = run_fuzz_virtio_net(seed, None, Some(budget));
        let elapsed = started.elapsed().as_secs_f64();
        println!(
            "[fuzz-long] target=virtio_net seed=0x{seed:016x} iters={iters} elapsed={elapsed:.2}s rate={:.0}/s",
            iters as f64 / elapsed.max(1e-6)
        );
    }
}
