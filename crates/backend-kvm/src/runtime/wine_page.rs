//! A stopped vCPU exchanges at most one page per exit. Guest addresses are
//! offsets into this session's RAM, never pointers or host file offsets.
use super::{GuestRam, Result, display::Display, intake::Intake};
pub const PORT: u16 = 0x520;
const PAGE: usize = 4096;

#[derive(Default)]
pub struct Transfer(Option<u64>);

impl Transfer {
    fn decode(&mut self, data: &[u8], ram: usize) -> Result<(u64, usize, u32)> {
        let word = u32::from_le_bytes(data.try_into().map_err(|_| "page command width")?);
        let page = u64::from(word & !4095);
        let length = ((word & 4092) + 4) as usize;
        let op = word & 3;
        if page == 0
            || page + PAGE as u64 > ram as u64
            || op == 3
            || self.0.is_some_and(|p| p != page)
            || (self.0.is_none() && op != 0)
        {
            return Err("invalid transfer page or operation".into());
        }
        self.0 = Some(page);
        Ok((page, length, op))
    }
    pub fn exchange(
        &mut self,
        data: &[u8],
        memory: &mut GuestRam,
        intake: &mut Intake,
        display: &mut Display,
    ) -> Result<()> {
        let (page, len, op) = self.decode(data, memory.length)?;
        let mut scratch = [0u8; PAGE];
        let chunk = &mut scratch[..len];
        if op == 0 {
            intake.read(chunk)?;
            memory.write(page, chunk)
        } else {
            memory.read_exact(page, chunk)?;
            if op == 1 {
                intake.confirm(chunk)
            } else {
                display.append(chunk)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_page_per_session() {
        let mut io = Transfer::default();
        for width in [0, 1, 2, 3, 5, 8, 4096] {
            assert!(io.decode(&vec![0; width], PAGE * 4).is_err());
        }
        for cmd in [0u32, 0xffc, 0x1001, 0x1002, 0x1003, 0x4000, 0xfffff000] {
            assert!(io.decode(&cmd.to_le_bytes(), PAGE * 4).is_err());
        }
        assert_eq!(
            io.decode(&0x3000u32.to_le_bytes(), PAGE * 4).unwrap(),
            (0x3000, 4, 0)
        );
        for cmd in [0x1000u32, 0x2002, 0x3003, 0x4000] {
            assert!(io.decode(&cmd.to_le_bytes(), PAGE * 4).is_err());
        }
        for len in (4..=PAGE).step_by(4) {
            for op in 0..=2u32 {
                let cmd = 0x3000 | (len as u32 - 4) | op;
                assert_eq!(
                    io.decode(&cmd.to_le_bytes(), PAGE * 4).unwrap(),
                    (0x3000, len, op)
                );
            }
        }
    }
    #[test]
    fn transfer_respects_single_pass_and_display_bounds() {
        let mut ram = GuestRam::new(PAGE * 4).unwrap();
        let mut intake = Intake::new(super::super::intake::Mode::Wine);
        let mut display = Display::with_frame(4);
        let mut io = Transfer::default();
        let mut send =
            |cmd: u32| io.exchange(&cmd.to_le_bytes(), &mut ram, &mut intake, &mut display);
        assert!(send(0x1000).is_err());
        assert!(send(0x1001).is_err());
        assert!(send(0x2002).is_err());
        assert!(send(0x1002).is_ok());
        assert!(send(0x1002).is_err());
    }
    #[test]
    fn decode_supports_high_pages_within_384mib_ram() {
        let mut io = Transfer::default();
        let ram = 384 * 1024 * 1024;
        let cmd = 0x17ff_f000u32 | (4096 - 4);
        assert_eq!(
            io.decode(&cmd.to_le_bytes(), ram).unwrap(),
            (0x17ff_f000, 4096, 0)
        );
        let out_of_range = 0x1800_0000u32;
        assert!(io.decode(&out_of_range.to_le_bytes(), ram).is_err());
    }
    fn run_fuzz_wine_page(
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
        let rams = [168 * 1024 * 1024usize, 384 * 1024 * 1024];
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
            let ram = rams[(iters as usize) & 1];
            let mut io = Transfer::default();
            let mut pinned: Option<u64> = None;
            for _ in 0..4 {
                let width = match next() % 6 {
                    0 => (next() % 8) as usize,
                    _ => 4,
                };
                let mut raw = vec![0u8; width];
                for b in &mut raw {
                    *b = next() as u8;
                }
                if width == 4 && next() % 3 == 0 {
                    let word = u32::from_le_bytes(raw.as_slice().try_into().unwrap());
                    let masked = word & (ram as u32 - 1);
                    raw = masked.to_le_bytes().to_vec();
                }
                match io.decode(&raw, ram) {
                    Ok((page, len, op)) => {
                        assert_eq!(width, 4);
                        assert!(page > 0 && page % PAGE as u64 == 0);
                        assert!(page + PAGE as u64 <= ram as u64);
                        assert!((4..=PAGE).contains(&len) && len % 4 == 0);
                        assert!(op <= 2);
                        if let Some(p) = pinned {
                            assert_eq!(page, p);
                        } else {
                            assert_eq!(op, 0);
                            pinned = Some(page);
                        }
                    }
                    Err(_) => {
                        if let Some(p) = pinned {
                            assert_eq!(io.0, Some(p));
                        }
                    }
                }
            }
            iters += 1;
        }
        iters
    }

    #[test]
    fn fuzz_wine_page_decoder_enforces_pinning_width_and_bounds() {
        run_fuzz_wine_page(0xd1b5_4a32_d192_ed03, Some(15_000), None);
    }

    #[test]
    #[ignore]
    fn fuzz_long_wine_page_decoder() {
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
        let iters = run_fuzz_wine_page(seed, None, Some(budget));
        let elapsed = started.elapsed().as_secs_f64();
        println!(
            "[fuzz-long] target=wine_page seed=0x{seed:016x} iters={iters} elapsed={elapsed:.2}s rate={:.0}/s",
            iters as f64 / elapsed.max(1e-6)
        );
    }
}
