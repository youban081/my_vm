//! Virtio 1.x MMIO, one split queue. Synchronous with the sole stopped vCPU.
//! The Linux driver negotiates one aligned 4096-byte segment per request.
use super::{GuestRam, Result};
use std::ops::Range;

pub const BASE: u64 = 0xd000_0000;
pub const IRQ: u32 = 5;
const MAX: u32 = 16;
const SIZE: usize = 4096;
const FEATURES: u32 = (1 << 1) | (1 << 2) | (1 << 6); // SIZE_MAX, SEG_MAX, BLK_SIZE
const READY: u32 = 15; // ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK

#[derive(Default)]
pub struct Block {
    device_sel: u32,
    driver_sel: u32,
    negotiated: [u32; 2],
    status: u32,
    queue: u32,
    size: u32,
    addr: [u64; 3],
    enabled: bool,
    pub irq: bool,
    cursor: u16,
}
#[derive(Clone, Copy, Default)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

fn region(addr: u64, len: u64, align: u64, limit: usize) -> Result<Range<u64>> {
    let end = addr.checked_add(len).ok_or("DMA overflow")?;
    if addr == 0 || !addr.is_multiple_of(align) || len == 0 || end > limit as u64 {
        return Err("invalid DMA range".into());
    }
    Ok(addr..end)
}
fn disjoint(regions: &[Range<u64>]) -> Result<()> {
    for (i, r) in regions.iter().enumerate() {
        if regions[..i]
            .iter()
            .any(|p| p.start < r.end && r.start < p.end)
        {
            return Err("overlapping disk buffers".into());
        }
    }
    Ok(())
}

impl GuestRam {
    fn read<const N: usize>(&self, addr: u64) -> Result<[u8; N]> {
        let r = region(addr, N as u64, 1, self.length)?;
        let mut bytes = [0u8; N];
        let ptr = self.address.ok_or("RAM released")?;
        // SAFETY: the guest address belongs to this mapping and was checked
        // above. The single vCPU is outside KVM_RUN. Only a copy escapes.
        unsafe {
            std::ptr::copy_nonoverlapping(
                ptr.as_ptr().cast::<u8>().add(r.start as usize),
                bytes.as_mut_ptr(),
                N,
            );
        }
        Ok(bytes)
    }
}

impl Block {
    pub fn handles(addr: u64) -> bool {
        (BASE..BASE + 512).contains(&addr)
    }
    fn offset(addr: u64, len: usize) -> Result<u64> {
        if !Self::handles(addr) || !addr.is_multiple_of(4) || len != 4 {
            return Err("invalid virtio MMIO width or address".into());
        }
        Ok(addr - BASE)
    }
    pub fn read(&self, addr: u64, data: &mut [u8]) -> Result<()> {
        let v = match Self::offset(addr, data.len())? {
            0 => 0x74726976,
            4 => 2,
            8 => 2,
            12 => 0xffff,
            0x10 => match self.device_sel {
                0 => FEATURES,
                1 => 1,
                _ => 0,
            },
            0x34 => {
                if self.queue == 0 {
                    MAX
                } else {
                    0
                }
            }
            0x44 => u32::from(self.enabled && self.queue == 0),
            0x60 => u32::from(self.irq),
            0x70 => self.status,
            0xfc => 0,
            0x100 => 512,
            0x104 => 0,
            0x108 | 0x114 => 4096,
            0x10c => 1,
            _ => return Err("unsupported block MMIO read".into()),
        };
        data.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }
    pub fn write(&mut self, addr: u64, data: &[u8], ram: &mut GuestRam) -> Result<()> {
        let off = Self::offset(addr, data.len())?;
        let val = u32::from_le_bytes(data.try_into().map_err(|_| "invalid register")?);
        let setup = self.status == 11 && self.queue == 0 && !self.enabled;
        match off {
            0x14 => self.device_sel = val,
            0x24 if self.status == 3 && val < 2 => self.driver_sel = val,
            0x20 if self.status == 3 => self.negotiated[self.driver_sel as usize] = val,
            0x30 => self.queue = val,
            0x38 if setup && (4..=MAX).contains(&val) && val.is_power_of_two() => self.size = val,
            0x44 if setup && val == 1 => {
                self.rings(ram)?;
                self.enabled = true;
            }
            0x44 if val == 0 && self.queue == 0 => {
                self.enabled = false;
                self.cursor = 0;
                self.irq = false;
            }
            0x50 if val == 0 && self.enabled && self.status == READY => {
                self.notify(ram, transfer)?
            }
            0x64 if val <= 1 => {
                if val == 1 {
                    self.irq = false;
                }
            }
            0x70 if val == 0 => *self = Self::default(),
            0x70 if matches!((self.status, val), (0, 1) | (1, 3))
                || (self.status == 3 && val == 11 && self.negotiated == [FEATURES, 1])
                || (self.status == 11 && val == READY && self.enabled) =>
            {
                self.status = val
            }
            0x80 | 0x90 | 0xa0 if setup => self.addr[((off - 0x80) >> 4) as usize] = u64::from(val),
            0x84 | 0x94 | 0xa4 if setup && val == 0 => (),
            _ => {
                return Err(format!(
                    "block register state rejected {off:x}/{val:x}/{}",
                    self.status
                ));
            }
        }
        Ok(())
    }
    fn rings(&self, ram: &GuestRam) -> Result<[Range<u64>; 3]> {
        let n = u64::from(self.size);
        if n < 4 || n > MAX.into() || !n.is_power_of_two() {
            return Err("invalid queue size".into());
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
            return Err("queue index out of range".into());
        }
        let addr = self.addr[0] + u64::from(i) * 16;
        Ok(Desc {
            addr: u64::from_le_bytes(ram.read(addr)?),
            len: u32::from_le_bytes(ram.read(addr + 8)?),
            flags: u16::from_le_bytes(ram.read(addr + 12)?),
            next: u16::from_le_bytes(ram.read(addr + 14)?),
        })
    }
    fn notify(
        &mut self,
        ram: &mut GuestRam,
        mut io: impl FnMut(bool, u8, &mut [u8; SIZE]) -> Result<()>,
    ) -> Result<()> {
        let rings = self.rings(ram)?;
        let [_, avail, used] = self.addr;
        let end = u16::from_le_bytes(ram.read(avail + 2)?);
        if u32::from(end.wrapping_sub(self.cursor)) > self.size {
            return Err("available ring overrun".into());
        }
        while self.cursor != end {
            let slot = u64::from(self.cursor) % u64::from(self.size);
            let head = u16::from_le_bytes(ram.read(avail + 4 + slot * 2)?);
            let a = self.descriptor(ram, head)?;
            let b = self.descriptor(ram, a.next)?;
            let c = self.descriptor(ram, b.next)?;
            if a.flags != 1
                || a.len != 16
                || !matches!(b.flags, 1 | 3)
                || b.len != SIZE as u32
                || c.flags != 2
                || c.len != 1
            {
                return Err("invalid disk descriptor chain".into());
            }
            let [r1, r2, r3] = rings.clone();
            disjoint(&[
                r1,
                r2,
                r3,
                region(a.addr, 16, 1, ram.length)?,
                region(b.addr, SIZE as u64, 1, ram.length)?,
                region(c.addr, 1, 1, ram.length)?,
            ])?;
            let op = u32::from_le_bytes(ram.read(a.addr)?);
            let sector = u64::from_le_bytes(ram.read(a.addr + 8)?);
            if op > 1 || (op == 0) != (b.flags == 3) || sector >= 512 || !sector.is_multiple_of(8) {
                return Err("disk direction, type or sector rejected".into());
            }
            let mut page = if op == 1 {
                ram.read(b.addr)?
            } else {
                [0; SIZE]
            };
            io(op == 1, (sector / 8) as u8, &mut page)?;
            if op == 0 {
                ram.write(b.addr, &page)?;
            }
            ram.write(c.addr, &[0])?;
            let written = if op == 0 { 4097u32 } else { 1 };
            ram.write(used + 4 + slot * 8, &u32::from(head).to_le_bytes())?;
            ram.write(used + 8 + slot * 8, &written.to_le_bytes())?;
            self.cursor = self.cursor.wrapping_add(1);
            ram.write(used + 2, &self.cursor.to_le_bytes())?;
            self.irq = true;
        }
        Ok(())
    }
}

// FD 0 is a connected, unnamed datagram endpoint for this worker only.
// No socket creation, path lookup, new descriptors or key in the VMM.
fn transfer(write: bool, index: u8, page: &mut [u8; SIZE]) -> Result<()> {
    let mut packet = [0u8; SIZE + 2];
    packet[0] = if write { b'W' } else { b'R' };
    packet[1] = index;
    let n = if write {
        packet[2..].copy_from_slice(page);
        packet.len()
    } else {
        2
    };
    // SAFETY: packet is live for exactly n readable bytes, bounded above.
    if unsafe { libc::write(0, packet.as_ptr().cast(), n) } != n as isize {
        return Err("disk send failed".into());
    }
    // SAFETY: the entire packet is writable. Extra space detects oversize replies.
    let got = unsafe { libc::read(0, packet.as_mut_ptr().cast(), packet.len()) };
    if write && got == 1 && packet[0] == b'K' {
        return Ok(());
    }
    if !write && got == SIZE as isize {
        page.copy_from_slice(&packet[..SIZE]);
        return Ok(());
    }
    Err("disk reply rejected".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn queue() -> (Block, GuestRam) {
        let d = Block {
            size: 4,
            enabled: true,
            status: READY,
            addr: [0x1000, 0x2000, 0x3000],
            ..Default::default()
        };
        let mut m = GuestRam::new(0x9000).unwrap();
        for (i, (addr, len, flags, next)) in [
            (0x4000u64, 16u32, 1u16, 1u16),
            (0x5000, 4096, 3, 2),
            (0x6000, 1, 2, 0),
        ]
        .into_iter()
        .enumerate()
        {
            let base = 0x1000 + 16 * i as u64;
            m.write(base, &addr.to_le_bytes()).unwrap();
            m.write(base + 8, &len.to_le_bytes()).unwrap();
            m.write(base + 12, &flags.to_le_bytes()).unwrap();
            m.write(base + 14, &next.to_le_bytes()).unwrap();
        }
        m.write(0x4008, &56u64.to_le_bytes()).unwrap();
        m.write(0x2002, &1u16.to_le_bytes()).unwrap();
        m.write(0x6000, &[0xff]).unwrap();
        (d, m)
    }
    #[test]
    fn read_publishes_used_bytes_and_ack_clears_interrupt() {
        let (mut d, mut m) = queue();
        d.notify(&mut m, |write, index, page| {
            assert!(!write);
            assert_eq!(index, 7);
            page.fill(37);
            Ok(())
        })
        .unwrap();
        assert_eq!(m.read::<4096>(0x5000).unwrap(), [37; 4096]);
        assert_eq!(m.read::<1>(0x6000).unwrap(), [0]);
        assert_eq!(u16::from_le_bytes(m.read(0x3002).unwrap()), 1);
        assert_eq!(u32::from_le_bytes(m.read(0x3008).unwrap()), 4097);
        assert!(d.irq);
        d.write(BASE + 0x64, &1u32.to_le_bytes(), &mut m).unwrap();
        assert!(!d.irq);
        d.notify(&mut m, |_, _, _| panic!("request replayed"))
            .unwrap();
        d.write(BASE + 0x70, &[0; 4], &mut m).unwrap();
        assert!(!d.enabled);
        assert!(d.write(BASE + 0x50, &[0; 4], &mut m).is_err());
    }
    #[test]
    fn wrapping_indices_and_last_block_write() {
        let (mut d, mut m) = queue();
        d.cursor = u16::MAX;
        m.write(0x2002, &[0; 2]).unwrap();
        m.write(0x4000, &1u32.to_le_bytes()).unwrap();
        m.write(0x4008, &504u64.to_le_bytes()).unwrap();
        m.write(0x101c, &1u16.to_le_bytes()).unwrap();
        m.write(0x5000, &[77; 4096]).unwrap();
        d.notify(&mut m, |write, index, page| {
            assert!(write);
            assert_eq!(index, 63);
            assert_eq!(*page, [77; 4096]);
            Ok(())
        })
        .unwrap();
        assert_eq!(d.cursor, 0);
        assert_eq!(u32::from_le_bytes(m.read(0x3020).unwrap()), 1);
    }
    #[test]
    fn untrusted_descriptors_never_reach_storage_or_publish_success() {
        for (addr, bytes) in [
            (0x2002, 5u16.to_le_bytes().to_vec()),
            (0x2004, 4u16.to_le_bytes().to_vec()),
            (0x100e, 0u16.to_le_bytes().to_vec()),
            (0x101e, 1u16.to_le_bytes().to_vec()),
            (0x1018, 4097u32.to_le_bytes().to_vec()),
            (0x101c, 1u16.to_le_bytes().to_vec()),
            (0x101c, 7u16.to_le_bytes().to_vec()),
            (0x102c, 0u16.to_le_bytes().to_vec()),
            (0x4008, 512u64.to_le_bytes().to_vec()),
            (0x4008, 7u64.to_le_bytes().to_vec()),
            (0x4000, 4u32.to_le_bytes().to_vec()),
            (0x1010, u64::MAX.to_le_bytes().to_vec()),
            (0x1010, 0x8001u64.to_le_bytes().to_vec()),
            (0x1010, 0x1000u64.to_le_bytes().to_vec()),
            (0x1020, 0x5fffu64.to_le_bytes().to_vec()),
            (0x1020, 0x3002u64.to_le_bytes().to_vec()),
        ] {
            let (mut d, mut m) = queue();
            m.write(addr, &bytes).unwrap();
            assert!(
                d.notify(&mut m, |_, _, _| panic!("invalid request reached storage"))
                    .is_err()
            );
            assert_eq!(m.read::<1>(0x6000).unwrap(), [0xff]);
            assert_eq!(d.cursor, 0);
            assert!(!d.irq);
        }
        let (mut d, mut m) = queue();
        assert!(
            d.notify(&mut m, |_, _, _| Err("storage unavailable".into()))
                .is_err()
        );
        assert_eq!(m.read::<1>(0x6000).unwrap(), [0xff]);
        assert!(!d.irq);
    }
    #[test]
    fn mmio_requires_exact_register_width_and_valid_negotiation() {
        let (_, mut m) = queue();
        let mut d = Block::default();
        for delta in 0..=512 {
            for width in 0..=8 {
                if width != 4 || delta % 4 != 0 || delta == 512 {
                    let mut data = [0; 8];
                    assert!(d.read(BASE + delta, &mut data[..width]).is_err());
                    assert!(d.write(BASE + delta, &data[..width], &mut m).is_err());
                }
            }
        }
        for off in [0x50, 0x44, 0x80, 0x70] {
            assert!(d.write(BASE + off, &15u32.to_le_bytes(), &mut m).is_err());
        }
        d.addr = [0x1000, 0x1010, 0x3000];
        d.size = 4;
        assert!(d.rings(&m).is_err());
        d.addr = [0x1000, 0x2000, 0x3001];
        assert!(d.rings(&m).is_err());
    }

    fn run_fuzz_virtio_blk(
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
        let (mut d, mut m) = queue();
        let mut buf = [0u8; 8];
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
            let off = next() % 520;
            let width = (next() as usize) % 9;
            if next() & 1 == 0 {
                let _ = d.read(BASE + off, &mut buf[..width]);
            } else {
                for b in &mut buf[..width] {
                    *b = next() as u8;
                }
                let _ = d.write(BASE + off, &buf[..width], &mut m);
            }
            iters += 1;
        }
        iters
    }

    #[test]
    fn fuzz_virtio_blk_mmio_and_descriptors() {
        run_fuzz_virtio_blk(0x2545_f491_4f6c_dd1d, Some(10_000), None);
    }

    #[test]
    #[ignore]
    fn fuzz_long_virtio_blk_mmio_and_descriptors() {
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
        let iters = run_fuzz_virtio_blk(seed, None, Some(budget));
        let elapsed = started.elapsed().as_secs_f64();
        println!(
            "[fuzz-long] target=virtio_blk seed=0x{seed:016x} iters={iters} elapsed={elapsed:.2}s rate={:.0}/s",
            iters as f64 / elapsed.max(1e-6)
        );
    }
}
