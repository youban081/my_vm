//! Isolated vault key-custody daemon. All master and per-item keys live strictly
//! inside mlock'd, MADV_DONTDUMP, zero-on-drop memory — never in Python/GTK heap.
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use host_security::{LockedBytes, Result, Zeroize, random_bytes, zeroize_slice};
use std::collections::{BTreeMap, BTreeSet};

pub const CHUNK: usize = 65536;
pub const MAX_ITEMS: usize = 1024;
const MAGIC: &[u8; 9] = b"VMFOLDER2";
const CATALOG_HEADER: usize = 25; // MAGIC(9) + salt(16)
const MAX_CATALOG_BYTES: usize = 512 * 1024;
const MAX_REPLY_BYTES: usize = MAX_CATALOG_BYTES + 64;
const MAX_AUTH_FAILURES: u32 = 5;
const MIN_PW_CHARS: usize = 12;
const MAX_PW_CHARS: usize = 256;

fn derive_master_key(password: &[u8], salt: &[u8]) -> Result<LockedBytes> {
    if salt.len() != 16 {
        return Err("invalid salt length".into());
    }
    let text = std::str::from_utf8(password).map_err(|_| "invalid password encoding")?;
    let chars = text.chars().count();
    if !(MIN_PW_CHARS..=MAX_PW_CHARS).contains(&chars) {
        return Err("invalid password length".into());
    }
    let params = Params::new(19456, 2, 1, Some(32)).map_err(|_| "invalid kdf params")?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
    let mut blocks = vec![Block::default(); params.block_count()];
    let mut key = LockedBytes::new(32)?;
    let res = argon2.hash_password_into_with_memory(password, salt, key.bytes_mut(), &mut blocks);
    blocks.zeroize();
    res.map_err(|_| "kdf failed")?;
    Ok(key)
}

fn parse_pw_frame(body: &[u8]) -> Option<(&[u8], &[u8])> {
    if body.len() < 18 {
        return None;
    }
    let salt = &body[..16];
    let pw_len = u16::from_be_bytes(body[16..18].try_into().unwrap()) as usize;
    if body.len() != 18 + pw_len {
        return None;
    }
    Some((salt, &body[18..]))
}

struct RotationFrame<'a> {
    cur_salt: &'a [u8],
    new_salt: &'a [u8],
    cur_pw: &'a [u8],
    new_pw: &'a [u8],
    rest: &'a [u8],
}

fn parse_rotation_frame(body: &[u8]) -> Option<RotationFrame<'_>> {
    if body.len() < 36 {
        return None;
    }
    let cur_salt = &body[..16];
    let new_salt = &body[16..32];
    let cur_len = u16::from_be_bytes(body[32..34].try_into().unwrap()) as usize;
    let new_len = u16::from_be_bytes(body[34..36].try_into().unwrap()) as usize;
    let needed = 36usize.checked_add(cur_len)?.checked_add(new_len)?;
    if body.len() < needed {
        return None;
    }
    Some(RotationFrame {
        cur_salt,
        new_salt,
        cur_pw: &body[36..36 + cur_len],
        new_pw: &body[36 + cur_len..needed],
        rest: &body[needed..],
    })
}

trait OutBuf {
    fn clear(&mut self);
    fn push(&mut self, b: u8);
    fn extend_from_slice(&mut self, s: &[u8]);
}

impl OutBuf for Vec<u8> {
    fn clear(&mut self) {
        self.clear();
    }
    fn push(&mut self, b: u8) {
        self.push(b);
    }
    fn extend_from_slice(&mut self, s: &[u8]) {
        self.extend_from_slice(s);
    }
}

struct LockedReply<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> LockedReply<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }
    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
    fn wipe(&mut self) {
        zeroize_slice(&mut self.buf[..self.len]);
        self.len = 0;
    }
}

impl OutBuf for LockedReply<'_> {
    fn clear(&mut self) {
        self.wipe();
    }
    fn push(&mut self, b: u8) {
        if self.len < self.buf.len() {
            self.buf[self.len] = b;
            self.len += 1;
        }
    }
    fn extend_from_slice(&mut self, s: &[u8]) {
        let end = self.len.saturating_add(s.len());
        if end <= self.buf.len() {
            self.buf[self.len..end].copy_from_slice(s);
            self.len = end;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Ok,
    AuthFailed,
    Error,
}

/// Pure in-memory key custody state machine (directly unit-testable and fuzzable).
pub struct Custody {
    master: Option<LockedBytes>,
    /// Contiguous mlock'd slab of 1024 * 32 = 32 KiB (only 8 locked pages).
    slab: LockedBytes,
    free_slots: Vec<usize>,
    /// Maps 16-byte item ref -> slot index in `slab`.
    slots: BTreeMap<[u8; 16], usize>,
    /// Monotonic chunk encryption state per slot: `Some((next_idx, total_size))`
    /// while a freshly created item is being written; `None` once sealed or opened.
    encrypt_state: Vec<Option<(u64, Option<u64>)>>,
    auth_failures: u32,
    scratch: LockedBytes,
}

impl Custody {
    pub fn new() -> Result<Self> {
        Ok(Self {
            master: None,
            slab: LockedBytes::new(MAX_ITEMS * 32)?,
            free_slots: (0..MAX_ITEMS).rev().collect(),
            slots: BTreeMap::new(),
            encrypt_state: vec![None; MAX_ITEMS],
            auth_failures: 0,
            scratch: LockedBytes::new(MAX_CATALOG_BYTES)?,
        })
    }

    pub fn wipe(&mut self) {
        if let Some(mut m) = self.master.take() {
            m.wipe();
        }
        self.slab.wipe();
        self.scratch.wipe();
        self.slots.clear();
        self.encrypt_state.fill(None);
        self.auth_failures = 0;
        self.free_slots = (0..MAX_ITEMS).rev().collect();
    }

    fn item_key(&self, item_ref: &[u8; 16]) -> Option<&[u8]> {
        let slot = *self.slots.get(item_ref)?;
        let start = slot * 32;
        Some(&self.slab.bytes()[start..start + 32])
    }

    fn insert_key(&mut self, item_ref: [u8; 16], key: &[u8], writable: bool) -> Result<()> {
        if key.len() != 32 || self.slots.contains_key(&item_ref) {
            return Err("invalid or duplicate item key".into());
        }
        let slot = self.free_slots.pop().ok_or("item key quota exceeded")?;
        let start = slot * 32;
        self.slab.bytes_mut()[start..start + 32].copy_from_slice(key);
        self.encrypt_state[slot] = if writable { Some((0, None)) } else { None };
        self.slots.insert(item_ref, slot);
        Ok(())
    }

    fn remove_key(&mut self, item_ref: &[u8; 16]) -> bool {
        if let Some(slot) = self.slots.remove(item_ref) {
            let start = slot * 32;
            zeroize_slice(&mut self.slab.bytes_mut()[start..start + 32]);
            self.encrypt_state[slot] = None;
            self.free_slots.push(slot);
            true
        } else {
            false
        }
    }

    /// Constant-time verification of current master key with lockout on repeated failure.
    fn verify_master_ct(&mut self, candidate: &[u8]) -> (bool, bool) {
        let Some(master) = self.master.as_ref() else {
            return (false, false);
        };
        if candidate.len() != 32 {
            return (false, false);
        }
        let mut diff = 0u8;
        for (&a, &b) in master.bytes().iter().zip(candidate.iter()) {
            diff |= core::hint::black_box(a ^ b);
        }
        if core::hint::black_box(diff) == 0 {
            self.auth_failures = 0;
            (true, false)
        } else {
            self.auth_failures = self.auth_failures.saturating_add(1);
            if self.auth_failures >= MAX_AUTH_FAILURES {
                self.wipe();
                (false, true)
            } else {
                (false, false)
            }
        }
    }

    fn chunk_aad(item_ref: &[u8; 16], total_size: u64) -> [u8; 33] {
        let mut aad = [0u8; 33];
        aad[..9].copy_from_slice(MAGIC);
        aad[9..25].copy_from_slice(item_ref);
        aad[25..33].copy_from_slice(&total_size.to_be_bytes());
        aad
    }

    fn chunk_nonce(index: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&index.to_be_bytes());
        nonce
    }

    fn seal_catalog_with_key<O: OutBuf>(
        &mut self,
        master_key: &[u8],
        body: &[u8],
        out: &mut O,
    ) -> (Reply, bool) {
        if master_key.len() != 32 || body.len() < CATALOG_HEADER + 2 {
            out.push(b'E');
            return (Reply::Error, false);
        }
        let header = &body[..CATALOG_HEADER];
        if !header.starts_with(MAGIC) {
            out.push(b'E');
            return (Reply::Error, false);
        }
        let count = u16::from_be_bytes(body[CATALOG_HEADER..CATALOG_HEADER + 2].try_into().unwrap())
            as usize;
        if count > MAX_ITEMS {
            out.push(b'E');
            return (Reply::Error, false);
        }
        let mut pos = CATALOG_HEADER + 2;
        let mut written = 0usize;
        let mut seen_refs: BTreeSet<[u8; 16]> = BTreeSet::new();
        let mut sealed_slots: Vec<usize> = Vec::with_capacity(count);
        self.scratch.bytes_mut()[..2].copy_from_slice(&(count as u16).to_be_bytes());
        written += 2;
        for _ in 0..count {
            if body.len().saturating_sub(pos) < 26 {
                self.scratch.wipe();
                out.push(b'E');
                return (Reply::Error, false);
            }
            let item_ref: [u8; 16] = body[pos..pos + 16].try_into().unwrap();
            let size = &body[pos + 16..pos + 24];
            let name_len =
                u16::from_be_bytes(body[pos + 24..pos + 26].try_into().unwrap()) as usize;
            pos += 26;
            if name_len == 0
                || name_len > 260
                || body.len().saturating_sub(pos) < name_len
                || !seen_refs.insert(item_ref)
            {
                self.scratch.wipe();
                out.push(b'E');
                return (Reply::Error, false);
            }
            let name = &body[pos..pos + name_len];
            pos += name_len;
            let Some(&slot) = self.slots.get(&item_ref) else {
                self.scratch.wipe();
                out.push(b'E');
                return (Reply::Error, false);
            };
            sealed_slots.push(slot);
            let rec_len = 16 + 32 + 8 + 2 + name_len;
            if written + rec_len > MAX_CATALOG_BYTES {
                self.scratch.wipe();
                out.push(b'E');
                return (Reply::Error, false);
            }
            let key_start = slot * 32;
            let dst = &mut self.scratch.bytes_mut()[written..written + rec_len];
            dst[0..16].copy_from_slice(&item_ref);
            dst[16..48].copy_from_slice(&self.slab.bytes()[key_start..key_start + 32]);
            dst[48..56].copy_from_slice(size);
            dst[56..58].copy_from_slice(&(name_len as u16).to_be_bytes());
            dst[58..].copy_from_slice(name);
            written += rec_len;
        }
        if pos != body.len() {
            self.scratch.wipe();
            out.push(b'E');
            return (Reply::Error, false);
        }
        let mut nonce = [0u8; 12];
        if random_bytes(&mut nonce).is_err() {
            self.scratch.wipe();
            out.push(b'E');
            return (Reply::Error, false);
        }
        let cipher = ChaCha20Poly1305::new_from_slice(master_key).unwrap();
        let buf = &mut self.scratch.bytes_mut()[..written];
        let Ok(tag) = cipher.encrypt_in_place_detached(Nonce::from_slice(&nonce), header, buf)
        else {
            self.scratch.wipe();
            out.push(b'E');
            return (Reply::Error, false);
        };
        // Freeze every sealed item read-only so its (key, nonce) can never be reused.
        for slot in sealed_slots {
            self.encrypt_state[slot] = None;
        }
        out.push(b'K');
        out.extend_from_slice(&nonce);
        out.extend_from_slice(buf);
        out.extend_from_slice(tag.as_slice());
        self.scratch.wipe();
        (Reply::Ok, false)
    }

    fn open_catalog<O: OutBuf>(&mut self, body: &[u8], out: &mut O) -> (Reply, bool) {
        if self.master.is_none()
            || !self.slots.is_empty()
            || body.len() < CATALOG_HEADER + 12 + 18
            || body.len() > CATALOG_HEADER + 12 + MAX_CATALOG_BYTES + 16
        {
            out.push(b'E');
            return (Reply::Error, false);
        }
        let header = &body[..CATALOG_HEADER];
        if !header.starts_with(MAGIC) {
            out.push(b'E');
            return (Reply::Error, false);
        }
        let nonce = &body[CATALOG_HEADER..CATALOG_HEADER + 12];
        let ct_and_tag = &body[CATALOG_HEADER + 12..];
        let ct_len = ct_and_tag.len() - 16;
        let tag = Tag::from_slice(&ct_and_tag[ct_len..]);
        let master_key = self.master.as_ref().unwrap().bytes();
        let cipher = ChaCha20Poly1305::new_from_slice(master_key).unwrap();
        let buf = &mut self.scratch.bytes_mut()[..ct_len];
        buf.copy_from_slice(&ct_and_tag[..ct_len]);
        if cipher
            .decrypt_in_place_detached(Nonce::from_slice(nonce), header, buf, tag)
            .is_err()
        {
            self.scratch.wipe();
            out.push(b'T');
            return (Reply::AuthFailed, false);
        }
        if ct_len < 2 {
            self.scratch.wipe();
            out.push(b'E');
            return (Reply::Error, false);
        }
        let count = u16::from_be_bytes(buf[..2].try_into().unwrap()) as usize;
        if count > MAX_ITEMS {
            self.scratch.wipe();
            out.push(b'E');
            return (Reply::Error, false);
        }
        // Pass 1: validate framing, uniqueness, and build metadata-only reply
        // directly over locked scratch memory without copying any keys to heap.
        let mut pos = 2usize;
        let mut meta = Vec::new();
        meta.extend_from_slice(&(count as u16).to_be_bytes());
        let mut seen_refs: BTreeSet<[u8; 16]> = BTreeSet::new();
        let mut key_offsets: Vec<([u8; 16], usize)> = Vec::with_capacity(count);
        for _ in 0..count {
            if ct_len.saturating_sub(pos) < 58 {
                self.scratch.wipe();
                out.push(b'E');
                return (Reply::Error, false);
            }
            let item_ref: [u8; 16] = buf[pos..pos + 16].try_into().unwrap();
            let key_off = pos + 16;
            let size = &buf[pos + 48..pos + 56];
            let name_len = u16::from_be_bytes(buf[pos + 56..pos + 58].try_into().unwrap()) as usize;
            pos += 58;
            if name_len == 0
                || name_len > 260
                || ct_len.saturating_sub(pos) < name_len
                || !seen_refs.insert(item_ref)
            {
                self.scratch.wipe();
                out.push(b'E');
                return (Reply::Error, false);
            }
            let name = &buf[pos..pos + name_len];
            pos += name_len;
            key_offsets.push((item_ref, key_off));
            meta.extend_from_slice(&item_ref);
            meta.extend_from_slice(size);
            meta.extend_from_slice(&(name_len as u16).to_be_bytes());
            meta.extend_from_slice(name);
        }
        if pos != ct_len {
            self.scratch.wipe();
            out.push(b'E');
            return (Reply::Error, false);
        }
        // Pass 2: copy validated keys directly from locked scratch into locked slab (read-only).
        for (item_ref, key_off) in key_offsets {
            let Some(slot) = self.free_slots.pop() else {
                self.wipe();
                out.push(b'E');
                return (Reply::Error, false);
            };
            let dst_start = slot * 32;
            self.slab.bytes_mut()[dst_start..dst_start + 32]
                .copy_from_slice(&self.scratch.bytes()[key_off..key_off + 32]);
            self.encrypt_state[slot] = None;
            self.slots.insert(item_ref, slot);
        }
        self.scratch.wipe();
        out.push(b'K');
        out.extend_from_slice(&meta);
        (Reply::Ok, false)
    }

    /// Process a single custody request. Writes reply bytes into `out`.
    /// Returns `(reply_kind, should_exit)`.
    pub fn handle(&mut self, req: &[u8], out: &mut Vec<u8>) -> (Reply, bool) {
        self.handle_out(req, out)
    }

    fn handle_out<O: OutBuf>(&mut self, req: &[u8], out: &mut O) -> (Reply, bool) {
        out.clear();
        let Some((&cmd, body)) = req.split_first() else {
            out.push(b'E');
            return (Reply::Error, false);
        };
        match cmd {
            // Init master key from raw 32-byte key (unit test helper) or password+salt ('K').
            #[cfg(test)]
            b'I' => {
                if self.master.is_some() || body.len() != 32 {
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                let Ok(mut key) = LockedBytes::new(32) else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                key.bytes_mut().copy_from_slice(body);
                self.master = Some(key);
                out.push(b'K');
                (Reply::Ok, false)
            }
            // Init master key inside locked custody via Argon2id: [salt(16), pw_len(u16 BE), pw].
            b'K' => {
                if self.master.is_some() {
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                let Some((salt, pw)) = parse_pw_frame(body) else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                let Ok(key) = derive_master_key(pw, salt) else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                self.master = Some(key);
                out.push(b'K');
                (Reply::Ok, false)
            }
            // Generate fresh 16-byte ref and 32-byte item key in locked memory.
            b'N' => {
                if self.master.is_none() || !body.is_empty() || self.slots.len() >= MAX_ITEMS {
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                let mut item_ref = [0u8; 16];
                let mut key = [0u8; 32];
                if random_bytes(&mut item_ref).is_err() || random_bytes(&mut key).is_err() {
                    zeroize_slice(&mut key);
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                let inserted = self.insert_key(item_ref, &key, true);
                zeroize_slice(&mut key);
                if inserted.is_err() {
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                out.push(b'K');
                out.extend_from_slice(&item_ref);
                (Reply::Ok, false)
            }
            // Encrypt one chunk: [ref(16), index(8 BE), total_size(8 BE), plain(0..=65536)].
            // Enforces strict monotonic chunk index per freshly created item to prevent nonce reuse.
            b'E' => {
                if self.master.is_none() || body.len() < 32 || body.len() > 32 + CHUNK {
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                let item_ref: [u8; 16] = body[0..16].try_into().unwrap();
                let index = u64::from_be_bytes(body[16..24].try_into().unwrap());
                let total_size = u64::from_be_bytes(body[24..32].try_into().unwrap());
                let plain = &body[32..];
                let Some(&slot) = self.slots.get(&item_ref) else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                let Some((expected_index, expected_total)) = self.encrypt_state[slot] else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                if index != expected_index || expected_total.is_some_and(|t| t != total_size) {
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                let expected_len = if total_size == 0 {
                    if index != 0 {
                        out.push(b'E');
                        return (Reply::Error, false);
                    }
                    0
                } else {
                    let Some(offset) = index.checked_mul(CHUNK as u64) else {
                        out.push(b'E');
                        return (Reply::Error, false);
                    };
                    if offset >= total_size {
                        out.push(b'E');
                        return (Reply::Error, false);
                    }
                    (total_size - offset).min(CHUNK as u64) as usize
                };
                if plain.len() != expected_len {
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                let Some(next_index) = index.checked_add(1) else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                let key_start = slot * 32;
                let cipher =
                    ChaCha20Poly1305::new_from_slice(&self.slab.bytes()[key_start..key_start + 32])
                        .unwrap();
                let nonce = Self::chunk_nonce(index);
                let aad = Self::chunk_aad(&item_ref, total_size);
                let buf = &mut self.scratch.bytes_mut()[..plain.len()];
                buf.copy_from_slice(plain);
                let Ok(tag) =
                    cipher.encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, buf)
                else {
                    zeroize_slice(buf);
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                self.encrypt_state[slot] = Some((next_index, Some(total_size)));
                out.push(b'K');
                out.extend_from_slice(buf);
                out.extend_from_slice(tag.as_slice());
                zeroize_slice(buf);
                (Reply::Ok, false)
            }
            // Decrypt one chunk: [ref(16), index(8 BE), total_size(8 BE), ct_and_tag(16..=65552)].
            b'D' => {
                if self.master.is_none() || body.len() < 48 || body.len() > 48 + CHUNK {
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                let item_ref: [u8; 16] = body[0..16].try_into().unwrap();
                let index = u64::from_be_bytes(body[16..24].try_into().unwrap());
                let total_size = u64::from_be_bytes(body[24..32].try_into().unwrap());
                let ct_len = body.len() - 48;
                let Some(key_bytes) = self.item_key(&item_ref) else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                let cipher = ChaCha20Poly1305::new_from_slice(key_bytes).unwrap();
                let nonce = Self::chunk_nonce(index);
                let aad = Self::chunk_aad(&item_ref, total_size);
                let tag = Tag::from_slice(&body[32 + ct_len..]);
                let buf = &mut self.scratch.bytes_mut()[..ct_len];
                buf.copy_from_slice(&body[32..32 + ct_len]);
                if cipher
                    .decrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, buf, tag)
                    .is_err()
                {
                    zeroize_slice(buf);
                    out.push(b'T');
                    return (Reply::AuthFailed, false);
                }
                out.push(b'K');
                out.extend_from_slice(buf);
                zeroize_slice(buf);
                (Reply::Ok, false)
            }
            // Remove item key and wipe its locked slot.
            b'R' => {
                if self.master.is_none() || body.len() != 16 {
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                let item_ref: [u8; 16] = body.try_into().unwrap();
                if self.remove_key(&item_ref) {
                    out.push(b'K');
                    (Reply::Ok, false)
                } else {
                    out.push(b'E');
                    (Reply::Error, false)
                }
            }
            // Seal catalog: [header(25), count(u16 BE), (ref(16), size(u64 BE), name_len(u16 BE), name)...]
            // Custody embeds each item's 32-byte locked key internally before encrypting.
            b'S' => {
                let Some(master) = self.master.as_ref() else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                let mut key_copy = [0u8; 32];
                key_copy.copy_from_slice(master.bytes());
                let res = self.seal_catalog_with_key(&key_copy, body, out);
                zeroize_slice(&mut key_copy);
                res
            }
            // Constant-time verification of current password via Argon2id before rotation.
            b'V' => {
                if self.master.is_none() {
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                let Some((salt, pw)) = parse_pw_frame(body) else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                let Ok(candidate) = derive_master_key(pw, salt) else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                let (ok, should_exit) = self.verify_master_ct(candidate.bytes());
                if ok {
                    out.push(b'K');
                    (Reply::Ok, false)
                } else {
                    out.push(b'T');
                    (Reply::AuthFailed, should_exit)
                }
            }
            // Preview-seal catalog under a candidate new password without mutating self.master.
            // Format: [cur_salt(16), new_salt(16), cur_len(u16), new_len(u16), cur_pw, new_pw, catalog...]
            b'Q' => {
                if self.master.is_none() {
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                let Some(rot) = parse_rotation_frame(body) else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                if rot.rest.len() < CATALOG_HEADER + 2 {
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                let Ok(cur_key) = derive_master_key(rot.cur_pw, rot.cur_salt) else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                let (ok, should_exit) = self.verify_master_ct(cur_key.bytes());
                if !ok {
                    out.push(b'T');
                    return (Reply::AuthFailed, should_exit);
                }
                let Ok(new_key) = derive_master_key(rot.new_pw, rot.new_salt) else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                self.seal_catalog_with_key(new_key.bytes(), rot.rest, out)
            }
            // Commit rotated password into locked memory and wipe previous master key.
            // Format: [cur_salt(16), new_salt(16), cur_len(u16), new_len(u16), cur_pw, new_pw]
            b'P' => {
                if self.master.is_none() {
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                let Some(rot) = parse_rotation_frame(body) else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                if !rot.rest.is_empty() {
                    out.push(b'E');
                    return (Reply::Error, false);
                }
                let Ok(cur_key) = derive_master_key(rot.cur_pw, rot.cur_salt) else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                let (ok, should_exit) = self.verify_master_ct(cur_key.bytes());
                if !ok {
                    out.push(b'T');
                    return (Reply::AuthFailed, should_exit);
                }
                let Ok(next_key) = derive_master_key(rot.new_pw, rot.new_salt) else {
                    out.push(b'E');
                    return (Reply::Error, false);
                };
                if let Some(mut old) = self.master.replace(next_key) {
                    old.wipe();
                }
                out.push(b'K');
                (Reply::Ok, false)
            }
            // Open catalog: [header(25), nonce(12), ciphertext_and_tag(>=18)].
            // Loads all item keys into locked slab and returns metadata ONLY (no keys!).
            b'O' => self.open_catalog(body, out),
            // Lock: wipe all keys and exit cleanly.
            b'L' => {
                self.wipe();
                out.push(b'K');
                (Reply::Ok, true)
            }
            _ => {
                out.push(b'E');
                (Reply::Error, false)
            }
        }
    }
}

fn read_exact_fd0(buf: &mut [u8]) -> Result<bool> {
    let mut got = 0;
    while got < buf.len() {
        // SAFETY: fd 0 is the verified private socket; subslice is valid and writable.
        let n = unsafe { libc::read(0, buf[got..].as_mut_ptr().cast(), buf.len() - got) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err("vault custody read failed".into());
        }
        if n == 0 {
            if got == 0 {
                return Ok(false);
            }
            return Err("truncated vault custody frame".into());
        }
        got += n as usize;
    }
    Ok(true)
}

fn write_all_fd0(buf: &[u8]) -> Result<()> {
    let mut sent = 0;
    while sent < buf.len() {
        // SAFETY: fd 0 is the verified private socket; subslice is valid and readable.
        let n = unsafe { libc::write(0, buf[sent..].as_ptr().cast(), buf.len() - sent) };
        if n <= 0 {
            if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err("vault custody write failed".into());
        }
        sent += n as usize;
    }
    Ok(())
}

/// Entrypoint for `vmctl __secure-vault-v1`.
pub fn custody_main() -> Result<()> {
    host_security::lock_vault_custody()?;
    let mut custody = Custody::new()?;
    let mut req_buf = LockedBytes::new(MAX_CATALOG_BYTES + 128)?;
    let mut reply_buf = LockedBytes::new(MAX_REPLY_BYTES)?;
    loop {
        let mut hdr = [0u8; 4];
        if !read_exact_fd0(&mut hdr)? {
            break;
        }
        let len = u32::from_be_bytes(hdr) as usize;
        if len == 0 || len > req_buf.bytes().len() {
            custody.wipe();
            req_buf.wipe();
            reply_buf.wipe();
            return Err("vault custody framing limit".into());
        }
        if !read_exact_fd0(&mut req_buf.bytes_mut()[..len])? {
            break;
        }
        let mut reply = LockedReply::new(reply_buf.bytes_mut());
        let (_, exit) = custody.handle_out(&req_buf.bytes()[..len], &mut reply);
        zeroize_slice(&mut req_buf.bytes_mut()[..len]);
        let rlen = (reply.as_slice().len() as u32).to_be_bytes();
        let write_res = write_all_fd0(&rlen).and_then(|()| write_all_fd0(reply.as_slice()));
        reply.wipe();
        write_res?;
        if exit {
            break;
        }
    }
    custody.wipe();
    req_buf.wipe();
    reply_buf.wipe();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pw_req(cmd: u8, salt: &[u8; 16], pw: &[u8]) -> Vec<u8> {
        let mut req = vec![cmd];
        req.extend_from_slice(salt);
        req.extend_from_slice(&(pw.len() as u16).to_be_bytes());
        req.extend_from_slice(pw);
        req
    }

    fn rot_req(
        cmd: u8,
        cur_salt: &[u8; 16],
        new_salt: &[u8; 16],
        cur_pw: &[u8],
        new_pw: &[u8],
        extra: &[u8],
    ) -> Vec<u8> {
        let mut req = vec![cmd];
        req.extend_from_slice(cur_salt);
        req.extend_from_slice(new_salt);
        req.extend_from_slice(&(cur_pw.len() as u16).to_be_bytes());
        req.extend_from_slice(&(new_pw.len() as u16).to_be_bytes());
        req.extend_from_slice(cur_pw);
        req.extend_from_slice(new_pw);
        req.extend_from_slice(extra);
        req
    }

    #[test]
    fn custody_roundtrip_and_zero_key_exposure() {
        let mut c = Custody::new().unwrap();
        let mut out = Vec::new();
        let salt = [0x77u8; 16];
        let pw = b"correct-horse-battery-staple";
        let bad_pw = b"wrong-horse-battery-staple!!";
        let init = pw_req(b'K', &salt, pw);
        assert_eq!(c.handle(&init, &mut out), (Reply::Ok, false));
        // Second init rejected.
        assert_eq!(c.handle(&init, &mut out), (Reply::Error, false));

        // Create item key (key stays inside custody, only 16-byte ref returns).
        assert_eq!(c.handle(b"N", &mut out), (Reply::Ok, false));
        assert_eq!(out.len(), 17);
        let item_ref: [u8; 16] = out[1..17].try_into().unwrap();
        let key_copy = c.item_key(&item_ref).unwrap().to_vec();

        // Encrypt + decrypt chunk.
        let mut enc_req = vec![b'E'];
        enc_req.extend_from_slice(&item_ref);
        enc_req.extend_from_slice(&0u64.to_be_bytes());
        enc_req.extend_from_slice(&11u64.to_be_bytes());
        enc_req.extend_from_slice(b"hello world");
        assert_eq!(c.handle(&enc_req, &mut out), (Reply::Ok, false));
        let ct = out[1..].to_vec();
        assert_eq!(ct.len(), 11 + 16);

        // Reusing chunk index 0 on same item must be rejected to prevent nonce reuse.
        assert_eq!(c.handle(&enc_req, &mut out), (Reply::Error, false));

        let mut dec_req = vec![b'D'];
        dec_req.extend_from_slice(&item_ref);
        dec_req.extend_from_slice(&0u64.to_be_bytes());
        dec_req.extend_from_slice(&11u64.to_be_bytes());
        dec_req.extend_from_slice(&ct);
        assert_eq!(c.handle(&dec_req, &mut out), (Reply::Ok, false));
        assert_eq!(&out[1..], b"hello world");

        // Swapped chunk index or tampered byte fails auth.
        let mut bad = dec_req.clone();
        bad[17 + 7] = 1;
        assert_eq!(c.handle(&bad, &mut out), (Reply::AuthFailed, false));
        let mut bad2 = dec_req.clone();
        bad2[33] ^= 1;
        assert_eq!(c.handle(&bad2, &mut out), (Reply::AuthFailed, false));

        // Duplicate item_ref in seal request must be rejected.
        let mut header = [0u8; 25];
        header[..9].copy_from_slice(MAGIC);
        header[9..25].copy_from_slice(&[0x77; 16]);
        let mut dup_seal = vec![b'S'];
        dup_seal.extend_from_slice(&header);
        dup_seal.extend_from_slice(&2u16.to_be_bytes());
        for name in [b"a.txt", b"b.txt"] {
            dup_seal.extend_from_slice(&item_ref);
            dup_seal.extend_from_slice(&11u64.to_be_bytes());
            dup_seal.extend_from_slice(&5u16.to_be_bytes());
            dup_seal.extend_from_slice(name);
        }
        assert_eq!(c.handle(&dup_seal, &mut out), (Reply::Error, false));

        // Seal catalog and verify open returns NO key bytes.
        let mut seal = vec![b'S'];
        seal.extend_from_slice(&header);
        seal.extend_from_slice(&1u16.to_be_bytes());
        seal.extend_from_slice(&item_ref);
        seal.extend_from_slice(&11u64.to_be_bytes());
        seal.extend_from_slice(&5u16.to_be_bytes());
        seal.extend_from_slice(b"a.txt");
        assert_eq!(c.handle(&seal, &mut out), (Reply::Ok, false));
        let sealed = out[1..].to_vec();

        // Sealed item is frozen read-only: further chunk encryption must fail.
        let mut enc_next = vec![b'E'];
        enc_next.extend_from_slice(&item_ref);
        enc_next.extend_from_slice(&1u64.to_be_bytes());
        enc_next.extend_from_slice(&11u64.to_be_bytes());
        enc_next.extend_from_slice(b"more");
        assert_eq!(c.handle(&enc_next, &mut out), (Reply::Error, false));

        // Open in a fresh custody instance.
        let mut c2 = Custody::new().unwrap();
        assert_eq!(c2.handle(&init, &mut out), (Reply::Ok, false));
        let mut open = vec![b'O'];
        open.extend_from_slice(&header);
        open.extend_from_slice(&sealed);
        assert_eq!(c2.handle(&open, &mut out), (Reply::Ok, false));
        assert!(!out.windows(32).any(|w| w == key_copy.as_slice()));
        assert!(!out.windows(16).any(|w| w == &pw[..16]));
        // Opened items are read-only; encryption must fail.
        assert_eq!(c2.handle(&enc_req, &mut out), (Reply::Error, false));
        // Reopened custody decrypts original chunk identically.
        assert_eq!(c2.handle(&dec_req, &mut out), (Reply::Ok, false));
        assert_eq!(&out[1..], b"hello world");

        // Wrong password fails auth.
        let mut c3 = Custody::new().unwrap();
        let wrong = pw_req(b'K', &salt, bad_pw);
        assert_eq!(c3.handle(&wrong, &mut out), (Reply::Ok, false));
        assert_eq!(c3.handle(&open, &mut out), (Reply::AuthFailed, false));

        // Verify password (constant-time), authenticated preview-seal, and authenticated commit.
        let verify_ok = pw_req(b'V', &salt, pw);
        assert_eq!(c2.handle(&verify_ok, &mut out), (Reply::Ok, false));
        let verify_bad = pw_req(b'V', &salt, bad_pw);
        assert_eq!(c2.handle(&verify_bad, &mut out), (Reply::AuthFailed, false));

        let new_salt = [0x88u8; 16];
        let new_pw = b"rotated-horse-battery-staple";
        let mut new_header = [0u8; 25];
        new_header[..9].copy_from_slice(MAGIC);
        new_header[9..25].copy_from_slice(&new_salt);
        let mut catalog_tail = new_header.to_vec();
        catalog_tail.extend_from_slice(&seal[1 + CATALOG_HEADER..]);
        // Unauthenticated Q (wrong current password) MUST fail!
        let bad_preview = rot_req(b'Q', &salt, &new_salt, bad_pw, new_pw, &catalog_tail);
        assert_eq!(
            c2.handle(&bad_preview, &mut out),
            (Reply::AuthFailed, false)
        );

        let preview = rot_req(b'Q', &salt, &new_salt, pw, new_pw, &catalog_tail);
        assert_eq!(c2.handle(&preview, &mut out), (Reply::Ok, false));
        let rotated_sealed = out[1..].to_vec();
        // Before commit, old password is still active; unauthenticated P MUST fail!
        let bad_commit = rot_req(b'P', &salt, &new_salt, bad_pw, new_pw, &[]);
        assert_eq!(c2.handle(&bad_commit, &mut out), (Reply::AuthFailed, false));
        assert_eq!(c2.handle(&verify_ok, &mut out), (Reply::Ok, false));

        let commit = rot_req(b'P', &salt, &new_salt, pw, new_pw, &[]);
        assert_eq!(c2.handle(&commit, &mut out), (Reply::Ok, false));
        // After commit, old password fails verification and new password succeeds.
        assert_eq!(c2.handle(&verify_ok, &mut out), (Reply::AuthFailed, false));
        let verify_new = pw_req(b'V', &new_salt, new_pw);
        assert_eq!(c2.handle(&verify_new, &mut out), (Reply::Ok, false));

        // 5 consecutive auth failures wipe custody and force exit.
        let mut c_lockout = Custody::new().unwrap();
        assert_eq!(c_lockout.handle(&init, &mut out), (Reply::Ok, false));
        for attempt in 1..=MAX_AUTH_FAILURES {
            let expected_exit = attempt == MAX_AUTH_FAILURES;
            assert_eq!(
                c_lockout.handle(&verify_bad, &mut out),
                (Reply::AuthFailed, expected_exit)
            );
        }
        assert!(c_lockout.master.is_none());

        // Rotated catalog opens under new_pw and decrypts existing item identically.
        let mut c4 = Custody::new().unwrap();
        let init_new = pw_req(b'K', &new_salt, new_pw);
        assert_eq!(c4.handle(&init_new, &mut out), (Reply::Ok, false));
        let mut open_new = vec![b'O'];
        open_new.extend_from_slice(&new_header);
        open_new.extend_from_slice(&rotated_sealed);
        assert_eq!(c4.handle(&open_new, &mut out), (Reply::Ok, false));
        assert_eq!(c4.handle(&dec_req, &mut out), (Reply::Ok, false));
        assert_eq!(&out[1..], b"hello world");

        // Lock wipes all keys and requests exit.
        assert_eq!(c2.handle(b"L", &mut out), (Reply::Ok, true));
        assert!(c2.master.is_none());
        assert!(c2.slots.is_empty());
    }

    #[test]
    fn custody_enforces_chunk_size_and_locked_reply_writer() {
        let mut c = Custody::new().unwrap();
        let mut backing = LockedBytes::new(MAX_REPLY_BYTES).unwrap();
        let mut init = vec![b'I'];
        init.extend_from_slice(&[0x55u8; 32]);
        {
            let mut reply = LockedReply::new(backing.bytes_mut());
            assert_eq!(c.handle_out(&init, &mut reply), (Reply::Ok, false));
            assert_eq!(reply.as_slice(), b"K");
            reply.wipe();
        }
        let item_ref: [u8; 16] = {
            let mut reply = LockedReply::new(backing.bytes_mut());
            assert_eq!(c.handle_out(b"N", &mut reply), (Reply::Ok, false));
            let r: [u8; 16] = reply.as_slice()[1..17].try_into().unwrap();
            reply.wipe();
            r
        };
        // Non-empty chunk for total_size=0 rejected; exact empty chunk 0 accepted; chunk 1 rejected.
        let mut bad_zero = vec![b'E'];
        bad_zero.extend_from_slice(&item_ref);
        bad_zero.extend_from_slice(&0u64.to_be_bytes());
        bad_zero.extend_from_slice(&0u64.to_be_bytes());
        bad_zero.extend_from_slice(b"x");
        {
            let mut reply = LockedReply::new(backing.bytes_mut());
            assert_eq!(c.handle_out(&bad_zero, &mut reply), (Reply::Error, false));
            reply.wipe();
        }
        bad_zero.pop();
        {
            let mut reply = LockedReply::new(backing.bytes_mut());
            assert_eq!(c.handle_out(&bad_zero, &mut reply), (Reply::Ok, false));
            reply.wipe();
        }
        // Index 1 on total_size=0 must fail.
        let mut extra = vec![b'E'];
        extra.extend_from_slice(&item_ref);
        extra.extend_from_slice(&1u64.to_be_bytes());
        extra.extend_from_slice(&0u64.to_be_bytes());
        {
            let mut reply = LockedReply::new(backing.bytes_mut());
            assert_eq!(c.handle_out(&extra, &mut reply), (Reply::Error, false));
            reply.wipe();
        }
        // Backing locked memory is zeroed after reply.wipe().
        assert!(backing.bytes()[..64].iter().all(|&b| b == 0));
    }

    fn run_fuzz_vault_custody(
        mut seed: u64,
        limit: Option<usize>,
        budget: Option<std::time::Duration>,
    ) -> u64 {
        let mut c = Custody::new().unwrap();
        let mut out = Vec::new();
        let mut init = vec![b'I'];
        init.extend_from_slice(&[0x19u8; 32]);
        assert_eq!(c.handle(&init, &mut out), (Reply::Ok, false));

        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let cmds = [
            b'I', b'N', b'E', b'D', b'R', b'S', b'O', b'V', b'Q', b'P', b'X', 0, 255,
        ];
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
            let cmd = cmds[next() as usize % cmds.len()];
            let len = (next() as usize) % 256;
            let mut req = vec![cmd];
            for _ in 0..len {
                req.push(next() as u8);
            }
            let (status, exit) = c.handle(&req, &mut out);
            assert!(!out.is_empty());
            if exit {
                assert!(c.master.is_none());
                assert_eq!(c.handle(&init, &mut out), (Reply::Ok, false));
                iters += 1;
                continue;
            }
            if cmd == b'N' && len == 0 && status == Reply::Ok {
                let mut rem = vec![b'R'];
                rem.extend_from_slice(&out[1..17]);
                assert_eq!(c.handle(&rem, &mut out), (Reply::Ok, false));
            }
            iters += 1;
        }
        iters
    }

    #[test]
    fn fuzz_vault_custody_ipc_protocol() {
        run_fuzz_vault_custody(0x517c_c1b7_2722_0a95, Some(10_000), None);
    }

    #[test]
    #[ignore]
    fn fuzz_long_vault_custody_ipc_protocol() {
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
        let iters = run_fuzz_vault_custody(seed, None, Some(budget));
        let elapsed = started.elapsed().as_secs_f64();
        println!(
            "[fuzz-long] target=vault_custody seed=0x{seed:016x} iters={iters} elapsed={elapsed:.2}s rate={:.0}/s",
            iters as f64 / elapsed.max(1e-6)
        );
    }
}
