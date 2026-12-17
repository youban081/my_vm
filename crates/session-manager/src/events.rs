//! Fixed analysis stream. Only normalized numbers leave the broker.
use super::*;

const KINDS: [&str; 10] = [
    "ubuntu",
    "dash",
    "create",
    "append",
    "decoy",
    "exit",
    "rss_kib",
    "unlink",
    "socket_errno",
    "end",
];
const FILE_KINDS: [&str; 18] = [
    "ubuntu",
    "kind",
    "bytes",
    "pid",
    "status",
    "rss_kib",
    "user_us",
    "sys_us",
    "entries",
    "fs_writes",
    "fs_deletes",
    "decoy_flag",
    "reaped",
    "spawns",
    "execs",
    "file_ops",
    "net_ops",
    "end",
];
const MAX_INPUT: usize = 1024;
fn number(field: &str) -> Option<u32> {
    if field.is_empty()
        || field.len() > 8
        || field.starts_with('0') && field.len() > 1
        || !field.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    field.parse().ok()
}

fn parse_mode(raw: &[u8], file: bool) -> Option<Vec<(u32, u32)>> {
    if raw.len() > MAX_INPUT || !raw.ends_with(b"\n") {
        return None;
    }
    let mut lines = std::str::from_utf8(raw).ok()?.split_terminator('\n');
    let kinds: &[&str] = if file { &FILE_KINDS } else { &KINDS };
    let mut rows: Vec<(u32, u32)> = Vec::with_capacity(kinds.len());
    for (i, kind) in kinds.iter().enumerate() {
        let line = lines.next()?;
        if line.len() > 64 {
            return None;
        }
        let mut fields = line.split(' ');
        if fields.next()? != "A4" || number(fields.next()?)? != i as u32 + 1 {
            return None;
        }
        let us = number(fields.next()?)?;
        if us > 10_000_000 || (i > 0 && us < rows[i - 1].0) || fields.next()? != *kind {
            return None;
        }
        let value = number(fields.next()?)?;
        let valid = if file {
            match i {
                0 => value == 2604,
                1 => matches!(value, 1 | 2),
                2 => (10..=65536).contains(&value),
                3 => (2..=4194304).contains(&value),
                4 => value <= 255 || (257..=320).contains(&value),
                5 => value <= 16384,
                6 | 7 => value <= 10_000_000,
                8 => value <= 32,
                9 | 10 => value <= 256,
                11 => value <= 3,
                12 => value <= 64,
                13 | 14 => value <= 256,
                15 | 16 => value <= 1024,
                17 => value == 18,
                _ => false,
            }
        } else {
            match i {
                0 => value == 2604,
                1 => (2..=4194304).contains(&value),
                2 => value == 5,
                3 => value == 9,
                4 => value == 1,
                5 => value == rows[1].1,
                6 => value <= 16384,
                7 => value == 2,
                8 => matches!(value, 38 | 97),
                9 => value == 10,
                _ => false,
            }
        };
        if !valid || fields.next().is_some() {
            return None;
        }
        rows.push((us, value));
    }
    lines.next().is_none().then_some(rows)
}

#[cfg(test)]
fn parse(raw: &[u8]) -> Option<Vec<(u32, u32)>> {
    parse_mode(raw, false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerMode {
    Fixture,
    File,
    Gui,
    Wine,
    Wow,
}

impl BrokerMode {
    fn arg(self) -> &'static str {
        match self {
            Self::Fixture => "__secure-broker-v1",
            Self::File => "__secure-file-broker-v1",
            Self::Gui => "__secure-gui-broker-v1",
            Self::Wine => "__secure-wine-broker-v1",
            Self::Wow => "__secure-wow-broker-v1",
        }
    }

    fn expected_fields(self) -> usize {
        match self {
            Self::Fixture => 20,
            Self::File | Self::Gui | Self::Wine | Self::Wow => 36,
        }
    }
}

pub fn broker_main(mode: BrokerMode) -> Result<()> {
    security::lock_broker()?;
    let mut raw = [0; MAX_INPUT + 1];
    let mut len = 0;
    let mut input = std::io::stdin().lock();
    while len < raw.len() {
        let n = input.read(&mut raw[len..]).map_err(|_| "read failed")?;
        if n == 0 {
            break;
        }
        len += n;
    }
    let rows = match mode {
        BrokerMode::Fixture => parse_mode(&raw[..len], false).ok_or("invalid event stream")?,
        BrokerMode::File => parse_mode(&raw[..len], true).ok_or("invalid event stream")?,
        BrokerMode::Gui => parse_gui_report(&raw[..len], false, false)?,
        BrokerMode::Wine => parse_gui_report(&raw[..len], true, false)?,
        BrokerMode::Wow => parse_gui_report(&raw[..len], true, true)?,
    };
    let mut output = std::io::stdout().lock();
    for (us, value) in rows {
        write!(output, "{us} {value} ").map_err(|_| "broker output")?;
    }
    output.flush().map_err(|_| "broker flush".into())
}

// Called only after worker disposal. No untrusted strings on the control pipe.
pub(super) fn broker(raw: &[u8], mode: BrokerMode) -> Result<String> {
    if raw.len() > MAX_INPUT {
        return Err("event quota".into());
    }
    let mut cmd = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    cmd.env_clear()
        .arg(mode.arg())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    security::arm_parent_death(&mut cmd);
    security::close_extra_fds(&mut cmd, None);
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let start = Instant::now();
    let expected_fields = mode.expected_fields();
    let result = (|| {
        child
            .stdin
            .take()
            .ok_or("broker input")?
            .write_all(raw)
            .map_err(|_| "broker data")?;
        loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                if !status.success() {
                    return Err("missing or malformed guest events".into());
                }
                break;
            }
            if start.elapsed() > Duration::from_millis(500) {
                return Err("broker timeout".into());
            }
            sleep(Duration::from_millis(2));
        }
        let mut output = String::new();
        child
            .stdout
            .take()
            .ok_or("broker output")?
            .take(449)
            .read_to_string(&mut output)
            .map_err(|_| "invalid broker output")?;
        if output.len() > 448
            || !output.bytes().all(|b| b.is_ascii_digit() || b == b' ')
            || output.split_whitespace().count() != expected_fields
        {
            return Err("broker schema".into());
        }
        Ok(output.trim_end().to_string())
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn gui_number(s: &str) -> Option<u32> {
    if s.is_empty()
        || s.len() > 9
        || (s.len() > 1 && s.starts_with('0'))
        || !s.bytes().all(|b| b.is_ascii_digit())
    {
        None
    } else {
        s.parse().ok()
    }
}
// GUI uses a separate parser because interactive sessions exceed file-analysis time limits.
fn parse_gui_report(raw: &[u8], wine: bool, wow: bool) -> Result<Vec<(u32, u32)>> {
    if raw.len() > 1024 || !raw.ends_with(b"\n") {
        return Err("GUI event quota".into());
    }
    let text = std::str::from_utf8(raw).map_err(|_| "GUI event encoding")?;
    let mut result = Vec::with_capacity(18);
    let mut last = 0;
    for (i, line) in text.split_terminator('\n').enumerate() {
        if i >= 18 || line.len() > 64 {
            return Err("GUI event count or line length".into());
        }
        let mut fields = line.split(' ');
        if fields.next() != Some("A4") || fields.next().and_then(number) != Some(i as u32 + 1) || {
            let t_str = fields.next().ok_or("GUI event schema")?;
            let kind = fields.next().ok_or("GUI event schema")?;
            let v_str = fields.next().ok_or("GUI event schema")?;
            if kind != FILE_KINDS[i] || fields.next().is_some() {
                return Err("GUI event schema".into());
            }
            let t = gui_number(t_str).ok_or("GUI time")?;
            let v = gui_number(v_str).ok_or("GUI value")?;
            let bound = match i {
                0 => v == 2604,
                1 if wow => matches!(v, 3 | 4),
                1 if wine => v == 3,
                1 => matches!(v, 1 | 2),
                2 if wow => (80..=100_663_304).contains(&v),
                2 if wine => (80..=7_340_040).contains(&v),
                2 => (10..=1_048_576).contains(&v),
                3 => (2..=4_194_304).contains(&v),
                4 => v <= 255 || (257..=320).contains(&v),
                5 if wow => v <= 393_216,
                5 => v <= 98_304,
                6 | 7 => v <= 600000000,
                8 => v <= 32,
                9 | 10 => v <= 256,
                11 => v <= 3,
                12 => v <= 64,
                13 | 14 => v <= 256,
                15 | 16 => v <= 1024,
                17 => v == 18,
                _ => false,
            };
            if !bound || t < last || t > 600000000 {
                return Err("GUI event bounds".into());
            }
            last = t;
            result.push((t, v));
            false
        } {
            return Err("GUI event schema".into());
        }
    }
    if result.len() != 18 {
        return Err("GUI events missing".into());
    }
    Ok(result)
}

#[cfg(test)]
pub(super) fn gui_report(raw: &[u8], wine: bool, wow: bool) -> Result<String> {
    let rows = parse_gui_report(raw, wine, wow)?;
    let mut out = String::new();
    for (i, (t, v)) in rows.into_iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        use std::fmt::Write as _;
        let _ = write!(out, "{t} {v}");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    const GOOD:&[u8]=b"A4 1 1 ubuntu 2604\nA4 2 2 dash 8\nA4 3 3 create 5\nA4 4 4 append 9\nA4 5 5 decoy 1\nA4 6 6 exit 8\nA4 7 7 rss_kib 128\nA4 8 8 unlink 2\nA4 9 9 socket_errno 38\nA4 10 10 end 10\n";
    #[test]
    fn file_and_fixture_evidence_cannot_be_interchanged() {
        let file = "A4 1 1 ubuntu 2604\nA4 2 2 kind 1\nA4 3 3 bytes 87\nA4 4 4 pid 17\nA4 5 5 status 0\nA4 6 6 rss_kib 128\nA4 7 7 user_us 23\nA4 8 8 sys_us 0\nA4 9 9 entries 1\nA4 10 10 fs_writes 2\nA4 11 11 fs_deletes 0\nA4 12 12 decoy_flag 1\nA4 13 13 reaped 0\nA4 14 14 spawns 1\nA4 15 15 execs 1\nA4 16 16 file_ops 2\nA4 17 17 net_ops 1\nA4 18 18 end 18\n";
        assert!(parse_mode(file.as_bytes(), true).is_some());
        assert!(parse(file.as_bytes()).is_none());
        assert!(parse_mode(GOOD, true).is_none());
        for (from, to) in [
            ("kind 1", "kind 3"),
            ("bytes 87", "bytes 65537"),
            ("status 0", "status 256"),
            ("entries 1", "entries 33"),
            ("fs_writes 2", "fs_writes 257"),
            ("fs_deletes 0", "fs_deletes 257"),
            ("decoy_flag 1", "decoy_flag 4"),
            ("reaped 0", "reaped 65"),
            ("spawns 1", "spawns 257"),
            ("execs 1", "execs 257"),
            ("file_ops 2", "file_ops 1025"),
            ("net_ops 1", "net_ops 1025"),
            ("end 18", "end 14"),
            ("pid 17", "pid 1"),
            ("sys_us 0", "sys_us -1"),
        ] {
            assert!(parse_mode(file.replace(from, to).as_bytes(), true).is_none());
        }
    }
    #[test]
    fn reject_gaps_replay_injection_and_wrong_process() {
        assert_eq!(parse(GOOD).unwrap()[1], (2, 8));
        for i in 0..GOOD.len() {
            assert!(parse(&GOOD[..i]).is_none());
        }
        let text = std::str::from_utf8(GOOD).unwrap();
        for (before, after) in [
            ("exit 8", "exit 9"),
            ("2 2", "3 2"),
            ("3 3", "3 1"),
            ("dash", "<script>"),
            ("create", "create\r"),
            ("128", "16385"),
            ("38", "0"),
            ("decoy", "decoy\nA4 5 5 decoy"),
            ("append", "\x1b[2J"),
            ("2604", "02604"),
        ] {
            assert!(parse(text.replace(before, after).as_bytes()).is_none());
        }
        assert!(parse(&[GOOD, GOOD].concat()).is_none());
        assert!(parse(&[b'0'; MAX_INPUT + 1]).is_none());
    }
    #[test]
    fn byte_mutations_cannot_smuggle_control_or_change_schema() {
        for i in 0..GOOD.len() {
            for byte in 0..=255 {
                let mut data = GOOD.to_vec();
                data[i] = byte;
                if let Some(rows) = parse(&data) {
                    assert_eq!(rows[1].1, rows[5].1);
                    assert!(rows.windows(2).all(|w| w[0].0 <= w[1].0));
                    assert!(
                        data.iter()
                            .all(|&b| b == b'\n' || b.is_ascii_graphic() || b == b' ')
                    );
                }
            }
        }
    }

    #[test]
    fn wow_gui_report_allows_pe32_and_large_bounds_only_in_wow_mode() {
        let base = "A4 1 1 ubuntu 2604\nA4 2 2 kind 4\nA4 3 3 bytes 100663304\nA4 4 4 pid 17\nA4 5 5 status 0\nA4 6 6 rss_kib 200000\nA4 7 7 user_us 23\nA4 8 8 sys_us 0\nA4 9 9 entries 0\nA4 10 10 fs_writes 2\nA4 11 11 fs_deletes 0\nA4 12 12 decoy_flag 0\nA4 13 13 reaped 0\nA4 14 14 spawns 0\nA4 15 15 execs 0\nA4 16 16 file_ops 0\nA4 17 17 net_ops 0\nA4 18 18 end 18\n";
        assert!(gui_report(base.as_bytes(), true, true).is_ok());
        assert!(gui_report(base.as_bytes(), true, false).is_err());
        assert!(gui_report(base.as_bytes(), false, false).is_err());
        assert!(gui_report(base.replace("kind 4", "kind 3").as_bytes(), true, true).is_ok());
        assert!(
            gui_report(
                base.replace("bytes 100663304", "bytes 100663305")
                    .as_bytes(),
                true,
                true
            )
            .is_err()
        );
        assert!(
            gui_report(
                base.replace("rss_kib 200000", "rss_kib 393217").as_bytes(),
                true,
                true
            )
            .is_err()
        );
    }

    fn run_fuzz_event_broker(
        mut seed: u64,
        limit: Option<usize>,
        budget: Option<std::time::Duration>,
    ) -> u64 {
        let base = b"A4 1 1 ubuntu 2604\nA4 2 2 kind 1\nA4 3 3 bytes 87\nA4 4 4 pid 17\nA4 5 5 status 0\nA4 6 6 rss_kib 128\nA4 7 7 user_us 23\nA4 8 8 sys_us 0\nA4 9 9 entries 1\nA4 10 10 fs_writes 2\nA4 11 11 fs_deletes 0\nA4 12 12 decoy_flag 1\nA4 13 13 reaped 0\nA4 14 14 spawns 1\nA4 15 15 execs 1\nA4 16 16 file_ops 2\nA4 17 17 net_ops 1\nA4 18 18 end 18\n";
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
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
            let mut data = base.to_vec();
            let mutations = 1 + (next() as usize % 4);
            for _ in 0..mutations {
                let pos = next() as usize % data.len();
                data[pos] = next() as u8;
            }
            if iters.is_multiple_of(5) {
                let trunc = next() as usize % data.len();
                data.truncate(trunc);
            }
            if let Some(rows) = parse_mode(&data, true) {
                assert_eq!(rows.len(), 18);
                assert_eq!(rows[0].1, 2604);
                assert_eq!(rows[17].1, 18);
                assert!(rows.windows(2).all(|w| w[0].0 <= w[1].0));
            }
            iters += 1;
        }
        iters
    }

    #[test]
    fn fuzz_event_broker_18_event_stream() {
        run_fuzz_event_broker(0xa076_1d64_78bd_642f, Some(10_000), None);
    }

    #[test]
    #[ignore]
    fn fuzz_long_event_broker_18_event_stream() {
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
        let iters = run_fuzz_event_broker(seed, None, Some(budget));
        let elapsed = started.elapsed().as_secs_f64();
        println!(
            "[fuzz-long] target=events_broker seed=0x{seed:016x} iters={iters} elapsed={elapsed:.2}s rate={:.0}/s",
            iters as f64 / elapsed.max(1e-6)
        );
    }

    fn run_fuzz_gui_report(
        mut seed: u64,
        limit: Option<usize>,
        budget: Option<std::time::Duration>,
    ) -> u64 {
        let base = b"A4 1 1 ubuntu 2604\nA4 2 2 kind 4\nA4 3 3 bytes 100663304\nA4 4 4 pid 17\nA4 5 5 status 0\nA4 6 6 rss_kib 200000\nA4 7 7 user_us 23\nA4 8 8 sys_us 0\nA4 9 9 entries 0\nA4 10 10 fs_writes 2\nA4 11 11 fs_deletes 0\nA4 12 12 decoy_flag 0\nA4 13 13 reaped 0\nA4 14 14 spawns 0\nA4 15 15 execs 0\nA4 16 16 file_ops 0\nA4 17 17 net_ops 0\nA4 18 18 end 18\n";
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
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
            let mut data = base.to_vec();
            let flips = 1 + (next() as usize % 4);
            for _ in 0..flips {
                let pos = next() as usize % data.len();
                data[pos] = next() as u8;
            }
            if iters.is_multiple_of(5) {
                let trunc = next() as usize % data.len();
                data.truncate(trunc);
            }
            let (wine, wow) = match iters % 3 {
                0 => (false, false),
                1 => (true, false),
                _ => (true, true),
            };
            if let Ok(out) = gui_report(&data, wine, wow) {
                let nums: Vec<u32> = out.split_whitespace().map(|s| s.parse().unwrap()).collect();
                assert_eq!(nums.len(), 36);
                assert_eq!(nums[1], 2604);
                assert_eq!(nums[35], 18);
                if wow {
                    assert!(matches!(nums[3], 3 | 4));
                } else if wine {
                    assert_eq!(nums[3], 3);
                } else {
                    assert!(matches!(nums[3], 1 | 2));
                }
            }
            iters += 1;
        }
        iters
    }

    #[test]
    fn fuzz_gui_wine_wow_event_parser() {
        run_fuzz_gui_report(0x1319_8a2e_0370_7344, Some(15_000), None);
    }

    #[test]
    #[ignore]
    fn fuzz_long_gui_wine_wow_event_parser() {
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
        let iters = run_fuzz_gui_report(seed, None, Some(budget));
        let elapsed = started.elapsed().as_secs_f64();
        println!(
            "[fuzz-long] target=events_gui_report seed=0x{seed:016x} iters={iters} elapsed={elapsed:.2}s rate={:.0}/s",
            iters as f64 / elapsed.max(1e-6)
        );
    }
}
