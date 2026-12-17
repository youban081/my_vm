//! Independent of the persistent folder. Receive one snapshot, never a pathname.
use super::*;
use host_security::{LockedBytes, PrivateBytes};
use sha2::{Digest, Sha256};

const WINE_CODE_MAX: usize = 2 * 1024 * 1024;
const WINE_STATE_MAX: usize = 5 * 1024 * 1024;
const WINE_BUNDLE_MAX: usize = 8 + WINE_CODE_MAX + WINE_STATE_MAX;
const WINE_OUTPUT_MAX: usize = WINE_STATE_MAX + 8200;
const WOW_CODE_MAX: usize = 32 * 1024 * 1024;
const WOW_STATE_MAX: usize = 64 * 1024 * 1024;
const WOW_BUNDLE_MAX: usize = 8 + WOW_CODE_MAX + WOW_STATE_MAX;
const WOW_OUTPUT_MAX: usize = WOW_STATE_MAX + 8200;

enum SampleBuf {
    Locked(LockedBytes),
    Private(PrivateBytes),
}

impl SampleBuf {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Locked(b) => b.bytes(),
            Self::Private(b) => b.bytes(),
        }
    }
    fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Locked(b) => b.bytes_mut(),
            Self::Private(b) => b.bytes_mut(),
        }
    }
    fn wipe(&mut self) {
        match self {
            Self::Locked(b) => b.wipe(),
            Self::Private(b) => b.wipe(),
        }
    }
}

pub const IDENTITY_PACKET: usize = 28;
pub const IDENTITY_RAW: usize = 24;

pub struct Identity([u8; IDENTITY_PACKET]);

impl Drop for Identity {
    fn drop(&mut self) {
        security::zeroize_slice(&mut self.0);
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn host_machine_ids() -> Vec<String> {
    let mut ids = Vec::new();
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(text) = std::fs::read_to_string(path) {
            let trimmed = text.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                ids.push(trimmed);
            }
        }
    }
    ids
}

fn host_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: buf is writable for its exact length.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end])
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

fn validate_identity_against(
    raw: &[u8],
    host_ids: &[String],
    host_name: Option<&str>,
) -> Result<[u8; IDENTITY_PACKET]> {
    if raw.len() != IDENTITY_RAW {
        return Err("invalid virtual identity length".into());
    }
    let machine = &raw[..16];
    let host = &raw[16..24];
    if machine.iter().all(|&b| b == 0) || host.iter().all(|&b| b == 0) {
        return Err("virtual identity cannot be zero".into());
    }
    let machine_hex = hex_lower(machine);
    if host_ids.iter().any(|h| h == &machine_hex) {
        return Err("virtual machine-id collides with host".into());
    }
    let vm_host = format!("vm-{}", hex_lower(host));
    if host_name.is_some_and(|h| h == vm_host) {
        return Err("virtual hostname collides with host".into());
    }
    let mut packet = [0u8; IDENTITY_PACKET];
    packet[..4].copy_from_slice(b"ID1\0");
    packet[4..28].copy_from_slice(raw);
    Ok(packet)
}

impl Identity {
    pub fn random() -> Result<Self> {
        let mut raw = [0u8; IDENTITY_RAW];
        security::random_bytes(&mut raw)?;
        // RFC 4122 version 4 UUID bits for valid systemd machine-id format.
        raw[6] = (raw[6] & 0x0f) | 0x40;
        raw[8] = (raw[8] & 0x3f) | 0x80;
        let host_ids = host_machine_ids();
        let host_name = host_hostname();
        let packet = validate_identity_against(&raw, &host_ids, host_name.as_deref())?;
        security::zeroize_slice(&mut raw);
        Ok(Self(packet))
    }

    pub fn from_raw(raw: &[u8]) -> Result<Self> {
        let host_ids = host_machine_ids();
        let host_name = host_hostname();
        Ok(Self(validate_identity_against(
            raw,
            &host_ids,
            host_name.as_deref(),
        )?))
    }

    pub fn packet(&self) -> &[u8] {
        &self.0
    }
}

pub struct Sample {
    bytes: SampleBuf,
    length: usize,
    digest: String,
    kind: u8,
    profile: Option<(LockedBytes, usize, usize)>,
    returned: Option<usize>,
    gui: bool,
    wine: bool,
    wow: bool,
    download_chunked: bool,
    url: Option<UrlResult>,
    progress: Option<(usize, usize)>,
    /// Largest guest stdout body accepted (8 KiB; 1 MiB for a user URL download).
    output_max: usize,
}

fn wine_kind(bytes: &[u8], wow: bool) -> Result<u8> {
    let header = if wow { b"WIN2" } else { b"WIN1" };
    let code_max = if wow { WOW_CODE_MAX } else { WINE_CODE_MAX };
    let state_max = if wow { WOW_STATE_MAX } else { WINE_STATE_MAX };
    if bytes.len() < 72 || !bytes.starts_with(header) {
        return Err("wine input header".into());
    }
    let n = u32::from_le_bytes(bytes[4..8].try_into().map_err(|_| "wine size")?) as usize;
    if !(64..=code_max).contains(&n) || bytes.len() < 8 + n || bytes.len() - 8 - n > state_max {
        return Err("wine input limits".into());
    }
    let pe = &bytes[8..8 + n];
    let offset = u32::from_le_bytes(pe[60..64].try_into().map_err(|_| "PE offset")?) as usize;
    if !pe.starts_with(b"MZ")
        || offset < 64
        || offset > n - 26
        || pe[offset + 23] & 32 != 0
        || pe[offset + 22] & 2 == 0
    {
        return Err("expected Windows executable".into());
    }
    if &pe[offset..offset + 6] == b"PE\x00\x00\x64\x86" && pe[offset + 24..offset + 26] == [11, 2] {
        return Ok(3);
    }
    if wow
        && &pe[offset..offset + 6] == b"PE\x00\x00\x4c\x01"
        && pe[offset + 24..offset + 26] == [11, 1]
    {
        return Ok(4);
    }
    Err(if wow {
        "expected Windows x86 or x64 executable"
    } else {
        "expected Windows x64 executable"
    }
    .into())
}

fn kind(bytes: &[u8]) -> Result<u8> {
    if bytes.starts_with(b"#!/bin/sh\n") && !bytes.contains(&0) {
        return Ok(1);
    }
    if bytes.len() >= 64
        && bytes.starts_with(b"\x7fELF\x02\x01\x01")
        && matches!(bytes[16], 2 | 3)
        && bytes[17..20] == [0, 62, 0]
    {
        return Ok(2);
    }
    Err("expected a Linux sh or x86-64 ELF input".into())
}

fn receive_into(dst: &mut [u8]) -> Result<usize> {
    let mut fd = libc::pollfd {
        fd: 0,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: the descriptor is initialized and writable for one entry.
    if unsafe { libc::poll(&mut fd, 1, 2000) } != 1 {
        return Err("file input timeout".into());
    }
    // SAFETY: dst is live and writable for its exact length. MSG_TRUNC returns full record length.
    let n = unsafe {
        libc::recv(
            0,
            dst.as_mut_ptr().cast(),
            dst.len(),
            libc::MSG_TRUNC | libc::MSG_DONTWAIT,
        )
    };
    if !(1..=dst.len() as isize).contains(&n) {
        return Err("file input length".into());
    }
    Ok(n as usize)
}

fn check_asset(body: &[u8]) -> Result<()> {
    if body.len() != 98
        || format!("{:x}", Sha256::digest(body))
            != "25afcf75dd3624ff4a516d955c54a01ba9f1a384868c9877cd74dc0eda55bcae"
    {
        return Err("signed release mismatch".into());
    }
    Ok(())
}

fn gateway_send(msg: &[u8]) -> Result<()> {
    // SAFETY: FD 0 is the verified local seqpacket socket; msg is live for its length.
    let sent = unsafe {
        libc::send(
            0,
            msg.as_ptr().cast(),
            msg.len(),
            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
        )
    };
    if sent != msg.len() as isize {
        return Err("gateway unavailable".into());
    }
    Ok(())
}

/// Guest TLS (docs/guest-tls-plan.md G3): one fixed request; the gateway answers with
/// "T<unix time>\n<host>\n<path>\n<64 hex seed>\n". The guest validates every field.
pub(super) fn request_target() -> Result<Vec<u8>> {
    gateway_send(b"TLS1")?;
    let mut reply = vec![0; 1 + netsim::TARGET_MAX + 1];
    let n = receive_into(&mut reply)?;
    if !(2..=1 + netsim::TARGET_MAX).contains(&n) || reply[0] != b'T' {
        return Err("gateway target refused".into());
    }
    reply.truncate(n);
    reply.remove(0);
    Ok(reply)
}

/// G4: upstream ciphertext to the gateway. False once the remote side has closed.
pub(super) fn send_upstream(data: &[u8]) -> Result<bool> {
    let mut msg = Vec::with_capacity(1 + data.len());
    msg.push(b'U');
    msg.extend_from_slice(data);
    let sent = gateway_send(&msg);
    msg.fill(0);
    sent?;
    let mut reply = [0; 2];
    match (receive_into(&mut reply)?, reply[0]) {
        (1, b'K') => Ok(true),
        (1, b'E') => Ok(false),
        _ => Err("gateway upstream refused".into()),
    }
}

/// G4: poll downstream ciphertext. Some(empty) = nothing yet, None = remote closed.
pub(super) fn poll_down() -> Result<Option<Vec<u8>>> {
    gateway_send(b"D")?;
    let mut reply = vec![0; 1 + netsim::STREAM_CHUNK_MAX + 1];
    let n = receive_into(&mut reply)?;
    match reply[0] {
        b'D' if n <= 1 + netsim::STREAM_CHUNK_MAX => {
            reply.copy_within(1..n, 0);
            reply.truncate(n - 1);
            Ok(Some(reply))
        }
        b'E' if n == 1 => Ok(None),
        _ => {
            reply.fill(0);
            Err("gateway downstream refused".into())
        }
    }
}

fn receive_packet(limit: usize) -> Result<(LockedBytes, usize)> {
    let mut bytes = LockedBytes::new(limit)?;
    let n = receive_into(bytes.bytes_mut())?;
    Ok((bytes, n))
}

fn frame(bytes: &[u8], header: &[u8; 4], max: usize) -> Result<()> {
    frame_limit(bytes, header, max, 32768)
}
fn frame_limit(bytes: &[u8], header: &[u8; 4], max: usize, state: usize) -> Result<()> {
    if bytes.len() < 8 || !bytes.starts_with(header) {
        return Err("app frame header".into());
    }
    let n = u32::from_le_bytes(bytes[4..8].try_into().map_err(|_| "frame length")?) as usize;
    if n > max || bytes.len() < 8 + n || bytes.len() - 8 - n > state {
        return Err("app frame quota".into());
    }
    Ok(())
}

/// Parse an APP2 packet in place: extract and validate the 24-byte per-app virtual
/// identity, then rewrite bytes[24..28] to APP1 so bytes[24..n] is a zero-copy APP1 frame.
#[cfg(test)]
fn parse_app2_in_place(buf: &mut [u8]) -> Result<(Identity, usize)> {
    parse_app_profile(buf, false)
}
fn parse_app_profile(buf: &mut [u8], gui: bool) -> Result<(Identity, usize)> {
    if buf.len() < 32 || !buf.starts_with(b"APP2") {
        return Err("app2 frame header".into());
    }
    let identity = Identity::from_raw(&buf[4..28])?;
    security::zeroize_slice(&mut buf[..24]);
    let header = if gui { b"GUI1" } else { b"APP1" };
    buf[24..28].copy_from_slice(header);
    if gui {
        frame_limit(&buf[24..], header, 4096, 131072)?;
    } else {
        frame(&buf[24..], header, 4096)?;
    }
    Ok((identity, 24))
}

const URL_BODY_MAX: usize = 1_048_576;
/// The in-guest TLS client ends its output with the SHA-256 of the body, so a refused or
/// interrupted session (which writes nothing, or only part) can never pass as a download.
const TRAILER: usize = 32;

/// Check "OUT1" + len + body + SHA-256(body) and return the body length.
fn checked_body(frame: &[u8], max_body: usize) -> Result<usize> {
    frame_limit(frame, b"OUT1", max_body + TRAILER, 0)?;
    let n = frame.len() - 8;
    if n <= TRAILER {
        return Err("empty download".into());
    }
    let (body, trailer) = frame[8..].split_at(n - TRAILER);
    if Sha256::digest(body)[..] != *trailer {
        return Err("download not confirmed by the guest client".into());
    }
    Ok(n - TRAILER)
}

#[derive(Default)]
struct UrlResult {
    staging: Option<session_store::download::Staging>,
    trailer: [u8; TRAILER],
}

impl UrlResult {
    // WOUT validation has already checked the absolute cursor and exact chunk size.
    // The guest's digest can straddle two datagrams; never stage it as body data.
    fn accept(&mut self, root: &Path, total: usize, pos: usize, part: &[u8]) -> Result<()> {
        if !(41..=URL_BODY_MAX + 40).contains(&total) {
            return Err("invalid URL result size".into());
        }
        let end = pos + part.len();
        let body_end = total - TRAILER;
        let start = if pos == 0 {
            if part.get(..4) != Some(b"OUT1")
                || part.get(4..8) != Some(&((total - 8) as u32).to_le_bytes())
            {
                return Err("invalid URL result header".into());
            }
            self.staging = Some(session_store::download::Staging::new(root, body_end - 8)?);
            8
        } else {
            0
        };
        let store = self.staging.as_mut().ok_or("missing URL storage")?;
        let split = part.len().min(body_end.saturating_sub(pos));
        if split > start {
            store.append(&part[start..split])?;
        }
        if end > body_end {
            self.trailer[pos.saturating_sub(body_end)..end - body_end]
                .copy_from_slice(&part[split..]);
        }
        if end == total {
            store.confirm(&self.trailer)?;
        }
        Ok(())
    }

    fn confirmed(&self) -> Result<(usize, [u8; 32])> {
        self.staging
            .as_ref()
            .ok_or("missing URL storage")?
            .confirmed()
    }

    fn release(self, mut send: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        let (length, digest) = self.confirmed()?;
        let mut prefix = *b"WOUT0000";
        prefix[4..].copy_from_slice(&((length + 40) as u32).to_le_bytes());
        let mut header = [0; 40];
        header[..4].copy_from_slice(b"DLF1");
        header[4..8].copy_from_slice(&(length as u32).to_le_bytes());
        header[8..].copy_from_slice(&digest);
        send(&prefix)?;
        send(&header)?;
        self.staging.ok_or("missing URL storage")?.replay(send)
    }
}

fn send_chunk(part: &[u8]) -> Result<()> {
    let mut fd = libc::pollfd {
        fd: 0,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: a single live descriptor on the local launcher socket.
    if unsafe { libc::poll(&mut fd, 1, 1500) } != 1 {
        return Err("result receiver unavailable".into());
    }
    gateway_send(part)
}

// Only the small fixed offline fixture uses an in-place envelope.
fn seal_download(buf: &mut [u8], received: usize, max: usize, runnable: bool) -> Result<usize> {
    let frame = buf.get(..received).ok_or("download bounds")?;
    frame_limit(frame, b"OUT1", max, 0)?;
    let body = &frame[8..];
    if runnable {
        kind(body)?;
    }
    let digest = Sha256::digest(body);
    let total = received + digest.len();
    if total > buf.len() {
        return Err("download envelope capacity".into());
    }
    buf.copy_within(8..received, 40);
    buf[..4].copy_from_slice(b"DLF1");
    buf[8..40].copy_from_slice(&digest);
    Ok(total)
}

impl Sample {
    pub fn receive(app: bool, gui: bool, wine: bool, wow: bool) -> Result<(Self, Identity)> {
        display::require_local_socket()?;
        let (packet, mut length) = receive_packet(if gui { 8 } else { 65536 })?;
        let mut bytes = SampleBuf::Locked(packet);
        if gui {
            if length != 8 || !bytes.bytes().starts_with(b"BIN1") {
                return Err("GUI binary header".into());
            }
            let n = u32::from_le_bytes(
                bytes.bytes()[4..8]
                    .try_into()
                    .map_err(|_| "GUI binary length")?,
            ) as usize;
            let max_code = if wow {
                WOW_BUNDLE_MAX
            } else if wine {
                WINE_BUNDLE_MAX
            } else {
                1048576
            };
            if !(10..=max_code).contains(&n) {
                return Err("GUI code quota".into());
            }
            let mut full = if wow {
                SampleBuf::Private(PrivateBytes::new(n.max(WOW_OUTPUT_MAX))?)
            } else {
                SampleBuf::Locked(LockedBytes::new(n.max(if wine {
                    WINE_OUTPUT_MAX
                } else {
                    139272
                }))?)
            };
            let mut pos = 0;
            while pos < n {
                let want = (n - pos).min(65536);
                let k = receive_into(&mut full.bytes_mut()[pos..pos + want])?;
                if k != want {
                    return Err("GUI code truncated".into());
                }
                pos += k;
            }
            bytes = full;
            length = n;
        }
        let data = &bytes.bytes()[..length];
        let kind = if wine {
            wine_kind(data, wow)?
        } else {
            kind(data)?
        };
        let digest = format!("{:x}", Sha256::digest(data));
        let (profile, identity) = if app {
            let (mut buf, n) = receive_packet(if wine {
                253
            } else if gui {
                135200
            } else {
                36896
            })?;
            if wine
                && (n < 32
                    || u32::from_le_bytes(
                        buf.bytes()[28..32].try_into().map_err(|_| "wine target")?,
                    ) as usize
                        != n - 32)
            {
                return Err("Wine requires a single launch field".into());
            }
            if gui {
                if !buf.bytes().starts_with(b"APP3") {
                    return Err("GUI profile required".into());
                }
                buf.bytes_mut()[..4].copy_from_slice(b"APP2");
            }
            let (identity, offset) = parse_app_profile(&mut buf.bytes_mut()[..n], gui)?;
            (Some((buf, offset, n)), identity)
        } else {
            (None, Identity::random()?)
        };
        Ok((
            Self {
                bytes,
                length,
                digest,
                kind,
                profile,
                returned: None,
                gui,
                wine,
                wow,
                download_chunked: false,
                url: None,
                progress: None,
                output_max: 8192,
            },
            identity,
        ))
    }
    pub fn data(&self) -> &[u8] {
        &self.bytes.bytes()[..self.length]
    }
    pub fn profile(&self) -> &[u8] {
        self.profile
            .as_ref()
            .map_or(&[0][..], |(buf, offset, n)| &buf.bytes()[*offset..*n])
    }
    pub fn wine_result(&mut self, data: &[u8]) -> Result<()> {
        if !(self.wine || self.download_chunked)
            || self.profile.is_none()
            || self.returned.is_some()
            || data.len() < 13
            || !data.starts_with(b"WOUT")
        {
            return Err("unexpected wine result".into());
        }
        let total =
            u32::from_le_bytes(data[4..8].try_into().map_err(|_| "result length")?) as usize;
        let pos = u32::from_le_bytes(data[8..12].try_into().map_err(|_| "chunk cursor")?) as usize;
        let max_total = if self.download_chunked {
            8 + self.output_max
        } else if self.wow {
            WOW_OUTPUT_MAX
        } else {
            WINE_OUTPUT_MAX
        };
        if !(8..=max_total).contains(&total)
            || self.progress.unwrap_or((total, 0)) != (total, pos)
            || pos >= total
            || data.len() != 12 + (total - pos).min(65536)
        {
            return Err("invalid wine chunk".into());
        }
        if let Some(url) = &mut self.url {
            url.accept(Path::new(ROOT), total, pos, &data[12..])?;
            let end = pos + data.len() - 12;
            self.progress = Some((total, end));
            if end == total {
                self.returned = Some(total);
            }
            return Ok(());
        }
        if pos == 0 {
            self.bytes.wipe();
        }
        let end = pos + data.len() - 12;
        self.bytes.bytes_mut()[pos..end].copy_from_slice(&data[12..]);
        self.progress = Some((total, end));
        if end == total {
            if self.download_chunked {
                frame_limit(&self.bytes.bytes()[..total], b"OUT1", self.output_max, 0)?;
            } else {
                frame_limit(
                    &self.bytes.bytes()[..total],
                    b"OUT1",
                    8192,
                    if self.wow {
                        WOW_STATE_MAX
                    } else {
                        WINE_STATE_MAX
                    },
                )?;
            }
            self.returned = Some(total);
        }
        Ok(())
    }
    pub fn result(&mut self, data: &[u8]) -> Result<()> {
        if self.wine || self.download_chunked || self.profile.is_none() || self.returned.is_some() {
            return Err("unexpected app reply".into());
        }
        if !self.gui && data.len() > 8 + self.output_max + 32768 {
            return Err("legacy result quota".into());
        }
        if self.gui {
            frame_limit(data, b"OUT1", 8192, 131072)?;
        } else {
            frame(data, b"OUT1", self.output_max)?;
        }
        self.bytes.wipe();
        self.bytes.bytes_mut()[..data.len()].copy_from_slice(data);
        self.returned = Some(data.len());
        Ok(())
    }
    pub fn receive_fetch_demo(mode: &str) -> Result<(Self, Identity)> {
        let vpn = matches!(mode, "fetch-vpn" | "fetch-url");
        let (mut sample, identity) = Self::receive(false, false, false, false)?;
        // fetch-sim: the pinned guest/apps/fetch-demo.c build (mock network only).
        // fetch-vpn: the pinned launcher "#!/bin/sh\nexec /usr/bin/tls-fetch\n" for the
        // in-guest TLS client baked into the verified download image.
        let expected = if vpn {
            "5304e3fea3fb0b1ff24ad5aa347da2ecf2daa8859ad340e82c8ac4224aea54bd"
        } else {
            "acf0ced9724830b8cb6ab238878660f69946633f02bc30e407e1cd2f990bc6d6"
        };
        if sample.digest != expected {
            return Err("unexpected mock downloader".into());
        }
        sample.download_chunked = vpn;
        if mode == "fetch-url" {
            sample.output_max = URL_BODY_MAX + TRAILER;
            sample.url = Some(UrlResult::default());
        }
        let mut empty = LockedBytes::new(8)?;
        empty.bytes_mut().copy_from_slice(b"APP1\0\0\0\0");
        sample.profile = Some((empty, 0, 8));
        Ok((sample, identity))
    }

    pub fn verify_receipt(&self) -> Result<()> {
        let n = self.returned.ok_or("missing receipt")?;
        let frame = &self.bytes.bytes()[..n];
        let len = checked_body(frame, 98)?;
        check_asset(&frame[8..8 + len])?;
        self.check_cancel()
    }

    pub fn check_fetch_demo(&self) -> Result<()> {
        let n = self.returned.ok_or("missing mock download")?;
        if &self.bytes.bytes()[..n] != b"OUT1\x12\0\0\0#!/bin/sh\nexit 23\n" {
            return Err("unexpected mock download".into());
        }
        self.check_cancel()
    }

    pub fn release_download(mut self) -> Result<()> {
        self.check_fetch_demo()?;
        let received = self.returned.take().ok_or("missing download")?;
        self.returned = Some(seal_download(self.bytes.bytes_mut(), received, 8192, true)?);
        self.send_result()
    }

    pub fn check_url_download(&self) -> Result<()> {
        let (length, _) = self.url.as_ref().ok_or("missing URL result")?.confirmed()?;
        if self.returned != Some(length + 40) {
            return Err("URL length mismatch".into());
        }
        self.check_cancel()
    }

    // Called only after worker + netsim retirement and successful overlay disposal.
    pub fn release_url_download(mut self) -> Result<()> {
        self.check_url_download()?;
        self.url
            .take()
            .ok_or("missing URL result")?
            .release(|part| {
                self.check_cancel()?;
                send_chunk(part)
            })
    }

    pub fn send_result(&self) -> Result<()> {
        if self.profile.is_some() {
            let n = self.returned.ok_or("missing app reply")?;
            if self.url.is_some() {
                return Err("URL requires separate release".into());
            }
            if self.wine {
                let mut h = *b"WOUT0000";
                h[4..].copy_from_slice(&(n as u32).to_le_bytes());
                send_chunk(&h)?;
                for part in self.bytes.bytes()[..n].chunks(65536) {
                    send_chunk(part)?;
                }
            } else {
                let mut fd = libc::pollfd {
                    fd: 0,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: n was checked against the locked buffer. Only the launcher receives this packet.
                if unsafe { libc::poll(&mut fd, 1, 1500) } != 1
                    // SAFETY: bytes slice is live for at least n bytes on the verified launcher socket.
                    || unsafe {
                        libc::send(
                            0,
                            self.bytes.bytes().as_ptr().cast(),
                            n,
                            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                        )
                    } != n as isize
                {
                    return Err("app launcher disconnected".into());
                }
            }
        }
        Ok(())
    }
    pub fn report_input(&self) {
        println!(
            "INPUT verified: sha256={} bytes={} kind={}",
            self.digest, self.length, self.kind
        );
    }
    pub fn check_cancel(&self) -> Result<()> {
        let mut buf = [0u8; 2];
        // SAFETY: one bounded non-blocking read of the launcher's local socket.
        let n = unsafe { libc::recv(0, buf.as_mut_ptr().cast(), 2, libc::MSG_DONTWAIT) };
        if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
            return Ok(());
        }
        if n == 0 || (n == 1 && buf[0] == b'!') {
            return Err("analysis cancelled".into());
        }
        Err("unexpected additional input".into())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn download_envelope_rejects_state_truncation_and_invalid_content() {
        let mut buf = [0; 96];
        let frame = b"OUT1\x12\0\0\0#!/bin/sh\nexit 23\n";
        buf[..frame.len()].copy_from_slice(frame);
        for n in [0, 7, frame.len() - 1, frame.len() + 1, usize::MAX] {
            assert!(seal_download(&mut buf, n, 8192, true).is_err());
        }
        assert!(seal_download(&mut buf[..40], frame.len(), 8192, true).is_err());
        buf[8] = 0;
        assert!(seal_download(&mut buf, frame.len(), 8192, true).is_err());
        buf[8] = b'#';
        let n = seal_download(&mut buf, frame.len(), 8192, true).unwrap();
        assert_eq!(&buf[40..n], &frame[8..]);
        assert_eq!(&buf[8..40], &Sha256::digest(&frame[8..])[..]);
        assert!(seal_download(&mut buf, n, 8192, true).is_err());
        let mut max = vec![b'a'; 40 + 8193];
        max[..frame.len()].copy_from_slice(frame);
        max[4..8].copy_from_slice(&8193u32.to_le_bytes());
        assert!(seal_download(&mut max, 8 + 8193, 8192, true).is_err());
        max[4..8].copy_from_slice(&8192u32.to_le_bytes());
        assert_eq!(
            seal_download(&mut max, 8 + 8192, 8192, true).unwrap(),
            40 + 8192
        );
        // The download image's 64 KiB limit applies only where it is asked for.
        let mut url = vec![b'a'; 40 + URL_BODY_MAX];
        url[..frame.len()].copy_from_slice(frame);
        url[4..8].copy_from_slice(&(URL_BODY_MAX as u32).to_le_bytes());
        assert!(seal_download(&mut url.clone(), 8 + URL_BODY_MAX, 8192, true).is_err());
        assert_eq!(
            seal_download(&mut url, 8 + URL_BODY_MAX, URL_BODY_MAX, false).unwrap(),
            40 + URL_BODY_MAX
        );
    }

    #[test]
    fn guest_download_needs_matching_digest_trailer() {
        let body = b"#!/bin/sh\nexit 0\n";
        let mut frame = b"OUT1".to_vec();
        frame.extend_from_slice(&((body.len() + TRAILER) as u32).to_le_bytes());
        frame.extend_from_slice(body);
        frame.extend_from_slice(&Sha256::digest(body));
        assert_eq!(checked_body(&frame, URL_BODY_MAX).unwrap(), body.len());
        // A refusal message, a truncated body or a flipped byte never passes.
        let mut text = b"OUT1\x19\0\0\0".to_vec();
        text.extend_from_slice(b"TLS refused: certificate\n");
        assert!(checked_body(&text, URL_BODY_MAX).is_err());
        let mut bad = frame.clone();
        bad[9] ^= 1;
        assert!(checked_body(&bad, URL_BODY_MAX).is_err());
        assert!(checked_body(&frame[..frame.len() - 1], URL_BODY_MAX).is_err());
        assert!(checked_body(&frame, body.len() - 1).is_err());
        let mut empty = b"OUT1\x20\0\0\0".to_vec();
        empty.extend_from_slice(&Sha256::digest(b""));
        assert!(checked_body(&empty, URL_BODY_MAX).is_err());
    }

    use super::*;
    #[test]
    fn encrypted_url_boundary_and_failure_cases() {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(security::random_id().unwrap());
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        for n in [1usize, 65496, 65497, 65521, 65528, 65529, URL_BODY_MAX] {
            let mut frame = b"OUT1".to_vec();
            frame.extend_from_slice(&((n + 32) as u32).to_le_bytes());
            frame.resize(n + 8, 42);
            let digest = Sha256::digest(&frame[8..]);
            frame.extend_from_slice(&digest);
            let mut stream = UrlResult::default();
            for (i, part) in frame.chunks(65536).enumerate() {
                assert!(stream.confirmed().is_err());
                stream.accept(&dir, frame.len(), i * 65536, part).unwrap();
            }
            let mut packets = Vec::new();
            stream
                .release(|p| {
                    packets.push(p.to_vec());
                    Ok(())
                })
                .unwrap();
            assert_eq!(&packets[0][..4], b"WOUT");
            assert_eq!(&packets[0][4..], &((n + 40) as u32).to_le_bytes());
            assert_eq!(&packets[1][..4], b"DLF1");
            assert_eq!(&packets[1][4..8], &(n as u32).to_le_bytes());
            assert_eq!(&packets[1][8..], &digest[..]);
            assert_eq!(packets[2..].concat(), frame[8..8 + n]);
        }
        let mut bad = UrlResult::default();
        let mut frame = [0u8; 41];
        frame[..8].copy_from_slice(b"OUT1\x21\0\0\0");
        assert!(bad.accept(&dir, 41, 0, &frame).is_err());
        assert!(bad.release(|_| panic!()).is_err());
        frame[4] = 0;
        assert!(UrlResult::default().accept(&dir, 41, 0, &frame).is_err());
        frame[4..8].copy_from_slice(&65532u32.to_le_bytes());
        let mut partial = UrlResult::default();
        let mut first = vec![0u8; 65536];
        first[..8].copy_from_slice(&frame[..8]);
        partial.accept(&dir, 65540, 0, &first).unwrap();
        assert!(partial.release(|_| panic!()).is_err());
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn wine_bounds_and_separation() {
        let mut input = vec![0u8; 264];
        input[..4].copy_from_slice(b"WIN1");
        input[4..8].copy_from_slice(&256u32.to_le_bytes());
        input[8..10].copy_from_slice(b"MZ");
        input[68] = 64;
        input[72..78].copy_from_slice(b"PE\0\0\x64\x86");
        input[94] = 2;
        input[96..98].copy_from_slice(&[11, 2]);
        assert_eq!(wine_kind(&input, false).unwrap(), 3);
        assert!(wine_kind(&input, true).is_err());
        assert!(kind(&input).is_err());
        for n in 0..input.len() {
            assert!(wine_kind(&input[..n], false).is_err())
        }
        for (pos, value) in [(68, 255), (76, 0x4c), (94, 0), (95, 32), (97, 1)] {
            let mut invalid = input.clone();
            invalid[pos] = value;
            assert!(wine_kind(&invalid, false).is_err())
        }
        let mut wow64 = input.clone();
        wow64[..4].copy_from_slice(b"WIN2");
        assert!(wine_kind(&wow64, false).is_err());
        assert_eq!(wine_kind(&wow64, true).unwrap(), 3);
        let mut wow32 = wow64.clone();
        wow32[76..78].copy_from_slice(&[0x4c, 0x01]);
        wow32[96..98].copy_from_slice(&[11, 1]);
        assert_eq!(wine_kind(&wow32, true).unwrap(), 4);
        assert!(wine_kind(&wow32, false).is_err());
        // Mismatched machine vs optional magic must be rejected.
        let mut mismatched = wow32.clone();
        mismatched[97] = 2;
        assert!(wine_kind(&mismatched, true).is_err());
        assert!(super::super::Case::parse("egress").is_err());
    }
    #[test]
    fn wine_results_are_ordered_and_single_use() {
        let mut sample = Sample {
            bytes: SampleBuf::Locked(LockedBytes::new(65540).unwrap()),
            length: 0,
            digest: String::new(),
            kind: 3,
            profile: Some((LockedBytes::new(32).unwrap(), 24, 32)),
            returned: None,
            gui: true,
            wine: true,
            wow: false,
            download_chunked: false,
            url: None,
            progress: None,
            output_max: 8192,
        };
        let mut first = b"WOUT".to_vec();
        first.extend_from_slice(&65540u32.to_le_bytes());
        first.extend_from_slice(&0u32.to_le_bytes());
        first.extend_from_slice(b"OUT1");
        first.resize(65548, 0);
        let mut last = first[..16].to_vec();
        last[8..12].copy_from_slice(&65536u32.to_le_bytes());
        assert!(sample.result(b"OUT1\0\0\0\0").is_err());
        assert!(sample.wine_result(&last).is_err());
        assert!(sample.wine_result(&first[..65547]).is_err());
        sample.wine_result(&first).unwrap();
        assert!(sample.wine_result(&first).is_err());
        assert!(sample.returned.is_none());
        sample.wine_result(&last).unwrap();
        assert_eq!(sample.returned, Some(65540));
        assert!(sample.wine_result(&last).is_err());
    }
    #[test]
    fn distinct_bounded_frames() {
        let mut f = b"APP1\x01\x00\x00\x00a".to_vec();
        assert!(frame(&f, b"APP1", 4096).is_ok());
        assert!(frame(&f[..8], b"APP1", 4096).is_err());
        assert!(frame(&f, b"OUT1", 8192).is_err());
        f.resize(9 + 32769, 0);
        assert!(frame(&f, b"APP1", 4096).is_err());
        f[4..8].copy_from_slice(&4097u32.to_le_bytes());
        assert!(frame(&f, b"APP1", 4096).is_err());
    }
    #[test]
    fn virtual_identity_is_random_and_rejects_zero_or_host_collision() {
        let a = Identity::random().unwrap();
        let b = Identity::random().unwrap();
        assert_eq!(a.packet().len(), IDENTITY_PACKET);
        assert!(a.packet().starts_with(b"ID1\0"));
        assert_ne!(a.packet(), b.packet());
        assert!(Identity::from_raw(&[0u8; 24]).is_err());
        let mut zero_host = [1u8; 24];
        zero_host[16..].fill(0);
        assert!(Identity::from_raw(&zero_host).is_err());
        let mut zero_machine = [1u8; 24];
        zero_machine[..16].fill(0);
        assert!(Identity::from_raw(&zero_machine).is_err());
        let raw = [0xab; 24];
        let colliding_id = vec![hex_lower(&raw[..16])];
        assert!(validate_identity_against(&raw, &colliding_id, None).is_err());
        let colliding_host = format!("vm-{}", hex_lower(&raw[16..]));
        assert!(validate_identity_against(&raw, &[], Some(&colliding_host)).is_err());
        assert!(validate_identity_against(&raw, &[], Some("other-host")).is_ok());
    }
    #[test]
    fn app2_frame_extracts_identity_and_rewrites_in_place() {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(b"APP2");
        pkt.extend_from_slice(&[0x42; 24]);
        pkt.extend_from_slice(&3u32.to_le_bytes());
        pkt.extend_from_slice(b"abc");
        let (id, off) = parse_app2_in_place(&mut pkt).unwrap();
        assert_eq!(off, 24);
        assert_eq!(&id.packet()[4..], &[0x42; 24]);
        assert_eq!(&pkt[off..], b"APP1\x03\x00\x00\x00abc");
        assert!(pkt[..24].iter().all(|&b| b == 0));
        let mut bad = b"APP1\x00\x00\x00\x00".to_vec();
        assert!(parse_app2_in_place(&mut bad).is_err());
    }
    #[test]
    fn only_supported_headers() {
        assert_eq!(kind(b"#!/bin/sh\nexit 0").unwrap(), 1);
        for payload in [
            b"#!/bin/sh\n\0".as_slice(),
            b"echo",
            b"#!/bin/bash\n",
            b"MZ",
            b"\x7fELF",
        ] {
            assert!(kind(payload).is_err());
        }
        let mut elf = [0u8; 64];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16] = 2;
        elf[18] = 62;
        assert_eq!(kind(&elf).unwrap(), 2);
        elf[18] = 3;
        assert!(kind(&elf).is_err());
    }

    fn run_fuzz_wine_wow_headers(
        mut seed: u64,
        limit: Option<usize>,
        budget: Option<std::time::Duration>,
    ) -> u64 {
        let mut base64 = vec![0u8; 264];
        base64[..4].copy_from_slice(b"WIN1");
        base64[4..8].copy_from_slice(&256u32.to_le_bytes());
        base64[8..10].copy_from_slice(b"MZ");
        base64[68] = 64;
        base64[72..78].copy_from_slice(b"PE\0\0\x64\x86");
        base64[94] = 2;
        base64[96..98].copy_from_slice(&[11, 2]);

        let mut base32 = base64.clone();
        base32[..4].copy_from_slice(b"WIN2");
        base32[76..78].copy_from_slice(&[0x4c, 0x01]);
        base32[96..98].copy_from_slice(&[11, 1]);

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
            let wow = iters % 2 == 1;
            let mut data = if wow { base32.clone() } else { base64.clone() };
            let flips = 1 + (next() as usize % 5);
            for _ in 0..flips {
                let pos = next() as usize % data.len();
                data[pos] = next() as u8;
            }
            if iters.is_multiple_of(4) {
                let len = next() as usize % data.len();
                data.truncate(len);
            }
            if let Ok(k) = wine_kind(&data, wow) {
                if wow {
                    assert!(matches!(k, 3 | 4));
                    assert!(data.starts_with(b"WIN2"));
                } else {
                    assert_eq!(k, 3);
                    assert!(data.starts_with(b"WIN1"));
                }
            }
            iters += 1;
        }
        iters
    }

    #[test]
    fn fuzz_wine_wow_headers_and_chunks() {
        run_fuzz_wine_wow_headers(0x243f_6a88_85a3_08d3, Some(20_000), None);
    }

    #[test]
    #[ignore]
    fn fuzz_long_wine_wow_headers_and_chunks() {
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
        let iters = run_fuzz_wine_wow_headers(seed, None, Some(budget));
        let elapsed = started.elapsed().as_secs_f64();
        println!(
            "[fuzz-long] target=intake_wine_wow seed=0x{seed:016x} iters={iters} elapsed={elapsed:.2}s rate={:.0}/s",
            iters as f64 / elapsed.max(1e-6)
        );
    }
}
