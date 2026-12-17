//! Offline preflight only. Never run wg-quick hooks or apply host routes.
use host_security::{LockedBytes, Result, no_dumps};
use std::fs::File;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;

const MAX: usize = 16 * 1024;

pub fn check_download_profile() -> Result<()> {
    no_dumps()?;
    // No path, key, endpoint or underlying OS error appears in diagnostics.
    let fd = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| "profile unavailable")?;
    let mut file = File::from(fd);
    let meta = file.metadata().map_err(|_| "profile unavailable")?;
    // SAFETY: no arguments or pointers.
    let uid = unsafe { libc::geteuid() };
    if !meta.is_file()
        || meta.uid() != uid
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
        || !(1..=MAX as u64).contains(&meta.len())
    {
        return Err("use a private, owner-only 0600 regular file".into());
    }
    let mut bytes = LockedBytes::new(MAX + 1)?;
    let mut used = 0;
    while used <= MAX {
        let n = file
            .read(&mut bytes.bytes_mut()[used..])
            .map_err(|_| "profile read failed")?;
        if n == 0 {
            break;
        }
        used += n;
    }
    if used != meta.len() as usize || !valid(&bytes.bytes()[..used]) {
        return Err("unsupported download profile".into());
    }
    Ok(())
}

fn key(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 44
        && b[43] == b'='
        && b"AEIMQUYcgkosw048".contains(&b[42])
        && b[..43]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/'))
        && b[..43].iter().any(|c| *c != b'A')
}

fn public_endpoint(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!(
            ip.octets(),
            [0 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [192, 0, 0, _]
                | [192, 88, 99, _]
                | [198, 18..=19, ..]
        )
}

// Syntax only. A future gateway must validate and pin resolved addresses
// independently. Never resolve a tunnel endpoint during offline inspection.
fn endpoint_syntax(value: &str) -> bool {
    if let Ok(addr) = value.parse::<SocketAddrV4>() {
        return addr.port() != 0 && public_endpoint(*addr.ip());
    }
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    host.len() <= 253
        && host.contains('.')
        && port.bytes().all(|c| c.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p != 0)
        && host.rsplit('.').next().is_some_and(|tld| {
            tld.len() >= 2
                && tld.bytes().all(|c| c.is_ascii_alphabetic())
                && !["local", "localhost", "internal", "lan", "home", "arpa"]
                    .iter()
                    .any(|n| tld.eq_ignore_ascii_case(n))
        })
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn private_network(value: &str) -> bool {
    let Some((addr, bits)) = value.split_once('/') else {
        return false;
    };
    let (Ok(ip), Ok(prefix)) = (addr.parse::<Ipv4Addr>(), bits.parse::<u8>()) else {
        return false;
    };
    let minimum = match ip.octets()[0] {
        10 => 8,
        172 => 12,
        _ => 16,
    };
    ip.is_private() && (minimum..=32).contains(&prefix) && bits.bytes().all(|c| c.is_ascii_digit())
}

fn valid(raw: &[u8]) -> bool {
    if raw.len() > MAX
        || raw
            .iter()
            .any(|c| !matches!(c, b' '..=b'~' | b'\n' | b'\r' | b'\t'))
    {
        return false;
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        return false;
    };
    let mut section = 0;
    let mut fields = 0u16;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if section == 0 && line == "[Interface]" {
            section = 1;
            continue;
        }
        if section == 1 && line == "[Peer]" {
            section = 2;
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            return false;
        };
        let value = value.trim();
        let bit = match (section, name.trim()) {
            (1, "PrivateKey") if key(value) => 1,
            (1, "Address") if private_network(value) => 2,
            (2, "PublicKey") if key(value) => 4,
            (2, "Endpoint") if endpoint_syntax(value) => 8,
            (2, "AllowedIPs")
                if matches!(value, "0.0.0.0/0" | "0.0.0.0/0, ::/0" | "0.0.0.0/0,::/0") =>
            {
                16
            }
            (1, "DNS")
                if value.split(',').all(|a| {
                    a.trim()
                        .parse::<Ipv4Addr>()
                        .is_ok_and(|ip| ip.is_private() || public_endpoint(ip))
                }) =>
            {
                32
            }
            (1, "MTU")
                if value
                    .parse::<u16>()
                    .is_ok_and(|n| (1280..=1500).contains(&n)) =>
            {
                64
            }
            (2, "PersistentKeepalive") if value.parse::<u16>().is_ok() => 128,
            (2, "PresharedKey") if key(value) => 256,
            _ => return false,
        };
        if fields & bit != 0 {
            return false;
        }
        fields |= bit;
    }
    fields & 31 == 31
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_common_profiles_and_rejects_hooks_duplicates_and_local_endpoints() {
        let fake = format!("{}E=", "A".repeat(42));
        let profile = format!(
            "[Interface]\nPrivateKey = {fake}\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n[Peer]\nPublicKey = {fake}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.1.1.1:51820\n"
        );
        assert!(valid(profile.as_bytes()));
        assert!(valid(
            profile
                .replace("/32", "/16")
                .replace("1.1.1.1", "gateway.example.org")
                .as_bytes()
        ));
        for endpoint in [
            "host.local:443",
            "a..org:443",
            "example.org:0",
            "localhost:443",
            "bad@host.org:443",
            "127.0.0.1:443",
        ] {
            assert!(!endpoint_syntax(endpoint));
        }
        assert!(!private_network("192.168.1.2/8"));
        assert!(valid(
            profile
                .replace("/0\n", "/0, ::/0\n")
                .replace('\n', "\r\n")
                .as_bytes()
        ));
        for extra in [
            "[Peer]",
            "PostUp = false",
            "Endpoint=8.8.8.8:443",
            "Table=auto",
            "\0",
        ] {
            assert!(!valid(format!("{profile}{extra}").as_bytes()));
        }
        for addr in [
            "127.0.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "localhost",
            "198.18.1.2",
            "0.0.0.0",
        ] {
            assert!(!valid(profile.replace("1.1.1.1", addr).as_bytes()));
        }
        assert!(!valid(profile.replace(&fake, "invalid").as_bytes()));
        assert!(!valid(&[b' '; MAX + 1]));
    }
}
