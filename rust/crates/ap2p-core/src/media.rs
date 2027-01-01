use core::fmt;
use std::collections::{BTreeMap, VecDeque};

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::NamespaceConfig;
use crate::derivations::{hkdf_sha256_32, is_valid_peer_id, to_hex};
use crate::envelope::{aes256gcm_open, aes256gcm_seal};
use crate::error::CoreError;
use crate::pq::{ED25519_PUB_LEN, MLDSA65_PUB_LEN, XWING_PUB_LEN};
use crate::transcript::{transcript_hash, transcript_hash_512};

pub const SFRAME_CIPHER_SUITE_AES_256_GCM_SHA512_128: u16 = 0x0005;
pub const SFRAME_KEY_LEN: usize = 32;
pub const SFRAME_SALT_LEN: usize = 12;
pub const SFRAME_TAG_LEN: usize = 16;
pub const MAX_SFRAME_HEADER_LEN: usize = 17;
pub const MAX_UNENCRYPTED_PREFIX_BYTES: usize = 32;
pub const MAX_MEDIA_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_MEDIA_RATCHET_STEP: u32 = 0x00ff_ffff;
pub const MAX_MEDIA_RATCHET_SKIP: u32 = 32;
pub const MAX_RETAINED_MEDIA_STEPS: usize = 4;
pub const MAX_ACTIVE_STREAM_SLOTS: usize = 8;
pub const MEDIA_REPLAY_WINDOW: u64 = 512;
pub const MEDIA_PRIOR_EPOCH_GRACE_MS: u64 = 5_000;
pub const MEDIA_PRIOR_EPOCH_MAX_FRAMES: u32 = 256;
pub const MEDIA_AUTO_RATCHET_CTR: u64 = 1u64 << 32;
const MAX_RETIRED_MEDIA_EPOCHS: usize = 32;
const MAX_DIRECT_STEP_DERIVE: u32 = 4_096;
const MAX_GROUP_SAFETY_MEMBERS: usize = 257;

type HmacSha256 = Hmac<Sha256>;

fn media_hmac_step(key: &[u8; 32], label: u8) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC key");
    mac.update(&[label]);
    let out = mac.finalize().into_bytes();
    let mut res = Zeroizing::new([0u8; 32]);
    res.copy_from_slice(&out);
    res
}

/// Derives the step base key `HMAC-SHA256(ratchet_key, 0x11)`.
pub fn media_step_base_key(ratchet_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    media_hmac_step(ratchet_key, 0x11)
}

/// Advances the media ratchet key `HMAC-SHA256(ratchet_key, 0x12)`.
pub fn media_step_next_rk(ratchet_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    media_hmac_step(ratchet_key, 0x12)
}

/// Packs `(epoch[4], ratchet_step[24-bit], stream_slot[8-bit])` into a 64-bit SFrame KID.
pub fn make_sframe_kid(epoch: [u8; 4], ratchet_step: u32, stream_slot: u8) -> Result<u64, CoreError> {
    if ratchet_step > MAX_MEDIA_RATCHET_STEP {
        return Err(CoreError::InvalidInput("media ratchet step exceeds 24 bits"));
    }
    let ep = u64::from(u32::from_be_bytes(epoch));
    Ok((ep << 32) | (u64::from(ratchet_step) << 8) | u64::from(stream_slot))
}

/// Unpacks a 64-bit SFrame KID into `(epoch[4], ratchet_step[24-bit], stream_slot[8-bit])`.
pub fn split_sframe_kid(kid: u64) -> ([u8; 4], u32, u8) {
    let epoch = ((kid >> 32) as u32).to_be_bytes();
    let ratchet_step = ((kid >> 8) & 0x00ff_ffff) as u32;
    let stream_slot = (kid & 0xff) as u8;
    (epoch, ratchet_step, stream_slot)
}

/// Formats a `u64` as exactly 16 lowercase hexadecimal characters for lossless JSON/JS transport.
pub fn format_u64_hex(v: u64) -> String {
    to_hex(&v.to_be_bytes())
}

/// Parses a `1..=16` ASCII hex string into a `u64`.
pub fn parse_u64_hex(s: &str) -> Result<u64, CoreError> {
    if s.is_empty() || s.len() > 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::InvalidInput("invalid hex u64"));
    }
    u64::from_str_radix(s, 16).map_err(|_| CoreError::InvalidInput("invalid hex u64"))
}

fn parse_fp_hex_32(hex: &str) -> Result<[u8; 32], CoreError> {
    let b = hex.as_bytes();
    if b.len() != 64 || !b.iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c)) {
        return Err(CoreError::InvalidInput("invalid fingerprint hex"));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = if b[i * 2].is_ascii_digit() {
            b[i * 2] - b'0'
        } else {
            b[i * 2] - b'a' + 10
        };
        let lo = if b[i * 2 + 1].is_ascii_digit() {
            b[i * 2 + 1] - b'0'
        } else {
            b[i * 2 + 1] - b'a' + 10
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Parsed canonical RFC 9605 SFrame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SFrameHeader {
    pub kid: u64,
    pub ctr: u64,
    pub encoded_len: usize,
}

fn encode_header_varint(val: u64, out: &mut Vec<u8>) -> (u8, u8) {
    if val < 8 {
        (0, val as u8)
    } else {
        let len = ((64 - val.leading_zeros()) as usize).div_ceil(8);
        let be = val.to_be_bytes();
        out.extend_from_slice(&be[8 - len..]);
        (1, (len - 1) as u8)
    }
}

/// Encodes `(kid, ctr)` using RFC 9605 minimal canonical header encoding.
pub fn encode_sframe_header(kid: u64, ctr: u64) -> Vec<u8> {
    let mut tail = Vec::with_capacity(16);
    let (x_flag, k_field) = encode_header_varint(kid, &mut tail);
    let (y_flag, c_field) = encode_header_varint(ctr, &mut tail);
    let b0 = (x_flag << 7) | (k_field << 4) | (y_flag << 3) | c_field;
    let mut out = Vec::with_capacity(1 + tail.len());
    out.push(b0);
    out.extend_from_slice(&tail);
    out
}

/// Decodes a canonical minimal RFC 9605 SFrame header from the start of `buf`.
/// Returns `None` on truncation or non-minimal encodings.
pub fn decode_sframe_header(buf: &[u8]) -> Option<SFrameHeader> {
    let b0 = *buf.first()?;
    let x_flag = (b0 >> 7) & 0x01;
    let k_field = (b0 >> 4) & 0x07;
    let y_flag = (b0 >> 3) & 0x01;
    let c_field = b0 & 0x07;

    let mut pos = 1usize;
    let kid = if x_flag == 0 {
        u64::from(k_field)
    } else {
        let len = usize::from(k_field) + 1;
        let slice = buf.get(pos..pos + len)?;
        if slice[0] == 0 {
            return None;
        }
        let mut val = 0u64;
        for &byte in slice {
            val = (val << 8) | u64::from(byte);
        }
        if val < 8 {
            return None;
        }
        pos += len;
        val
    };

    let ctr = if y_flag == 0 {
        u64::from(c_field)
    } else {
        let len = usize::from(c_field) + 1;
        let slice = buf.get(pos..pos + len)?;
        if slice[0] == 0 {
            return None;
        }
        let mut val = 0u64;
        for &byte in slice {
            val = (val << 8) | u64::from(byte);
        }
        if val < 8 {
            return None;
        }
        pos += len;
        val
    };

    Some(SFrameHeader {
        kid,
        ctr,
        encoded_len: pos,
    })
}

/// Identity binding inputs committed into a room member's media commitment.
pub struct MemberIdentityBind<'a> {
    pub effective_root_fp_hex: &'a str,
    pub device_ed_pub: &'a [u8; ED25519_PUB_LEN],
    pub device_mldsa_pub: &'a [u8; MLDSA65_PUB_LEN],
    pub cert_hash: Option<&'a [u8; 32]>,
}

/// Computes `T(["room/member-bind/v1", peer_id, rk, tag, root_fp, dev_ed, dev_ml, cert_hash])`.
pub fn member_media_commitment(
    peer_id: &str,
    rk: &[u8; XWING_PUB_LEN],
    id: Option<&MemberIdentityBind<'_>>,
) -> Result<[u8; 32], CoreError> {
    if !is_valid_peer_id(peer_id) {
        return Err(CoreError::InvalidPeerId);
    }
    match id {
        Some(b) => {
            let root_fp_bytes = parse_fp_hex_32(b.effective_root_fp_hex)?;
            Ok(transcript_hash(&[
                b"room/member-bind/v1",
                peer_id.as_bytes(),
                rk,
                &[0x01],
                &root_fp_bytes,
                b.device_ed_pub,
                b.device_mldsa_pub,
                b.cert_hash.map(|h| h.as_slice()).unwrap_or(&[]),
            ]))
        }
        None => Ok(transcript_hash(&[
            b"room/member-bind/v1",
            peer_id.as_bytes(),
            rk,
            &[0x00],
            &[],
            &[],
            &[],
            &[],
        ])),
    }
}

fn format_60_digit_safety_number(digest: &[u8; 64]) -> Vec<String> {
    (0..12)
        .map(|g| {
            let mut n: u64 = 0;
            for &byte in &digest[g * 5..g * 5 + 5] {
                n = (n << 8) | u64::from(byte);
            }
            format!("{:05}", n % 100_000)
        })
        .collect()
}

/// Computes the 60-digit (12 × 5 decimal digits) pairwise room safety number
/// from two distinct member commitments.
pub fn compute_peer_safety_number(
    cfg: &NamespaceConfig,
    room_id: &str,
    commit_a: &[u8; 32],
    commit_b: &[u8; 32],
) -> Result<Vec<String>, CoreError> {
    if room_id.is_empty() || commit_a == commit_b {
        return Err(CoreError::InvalidInput("invalid safety number inputs"));
    }
    let (min_c, max_c) = if commit_a <= commit_b {
        (commit_a, commit_b)
    } else {
        (commit_b, commit_a)
    };
    let digest = transcript_hash_512(&[
        cfg.namespace().as_bytes(),
        b"room/peer-safety/v1",
        room_id.as_bytes(),
        min_c,
        max_c,
    ]);
    Ok(format_60_digit_safety_number(&digest))
}

/// Computes the 60-digit (12 × 5 decimal digits) group media safety number
/// over `2..=257` distinct member commitments.
pub fn compute_group_safety_number(
    cfg: &NamespaceConfig,
    room_id: &str,
    commits: &[[u8; 32]],
) -> Result<Vec<String>, CoreError> {
    if room_id.is_empty() || commits.len() < 2 || commits.len() > MAX_GROUP_SAFETY_MEMBERS {
        return Err(CoreError::InvalidInput("invalid group safety number member count"));
    }
    let mut sorted = commits.to_vec();
    sorted.sort();
    for pair in sorted.windows(2) {
        if pair[0] == pair[1] {
            return Err(CoreError::InvalidInput("duplicate member commitment"));
        }
    }
    let mut concat = Vec::with_capacity(sorted.len() * 32);
    for c in &sorted {
        concat.extend_from_slice(c);
    }
    let count_be = (sorted.len() as u32).to_be_bytes();
    let digest = transcript_hash_512(&[
        cfg.namespace().as_bytes(),
        b"room/group-safety/v1",
        room_id.as_bytes(),
        &count_be,
        &concat,
    ]);
    Ok(format_60_digit_safety_number(&digest))
}

/// Derived RFC 9605 `AES_256_GCM_SHA512_128` key and salt for a single KID.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DerivedSFrameKey {
    #[zeroize(skip)]
    kid: u64,
    key: [u8; SFRAME_KEY_LEN],
    salt: [u8; SFRAME_SALT_LEN],
}

impl DerivedSFrameKey {
    pub fn kid(&self) -> u64 {
        self.kid
    }

    pub fn key(&self) -> &[u8; SFRAME_KEY_LEN] {
        &self.key
    }

    pub fn salt(&self) -> &[u8; SFRAME_SALT_LEN] {
        &self.salt
    }
}

impl fmt::Debug for DerivedSFrameKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedSFrameKey")
            .field("kid", &format_u64_hex(self.kid))
            .field("key", &"<redacted>")
            .field("salt", &"<redacted>")
            .finish()
    }
}

/// Derives RFC 9605 `AES_256_GCM_SHA512_128` `(key, salt)` from `base_key` and `kid`.
pub fn derive_sframe_key_salt(base_key: &[u8; 32], kid: u64) -> DerivedSFrameKey {
    let hk = Hkdf::<Sha512>::new(Some(&[]), base_key);
    let mut key_info = Vec::with_capacity(22 + 8 + 2);
    key_info.extend_from_slice(b"SFrame 1.0 Secret key ");
    key_info.extend_from_slice(&kid.to_be_bytes());
    key_info.extend_from_slice(&SFRAME_CIPHER_SUITE_AES_256_GCM_SHA512_128.to_be_bytes());
    let mut key = [0u8; SFRAME_KEY_LEN];
    hk.expand(&key_info, &mut key)
        .expect("HKDF-SHA512 key expand cannot fail");

    let mut salt_info = Vec::with_capacity(23 + 8 + 2);
    salt_info.extend_from_slice(b"SFrame 1.0 Secret salt ");
    salt_info.extend_from_slice(&kid.to_be_bytes());
    salt_info.extend_from_slice(&SFRAME_CIPHER_SUITE_AES_256_GCM_SHA512_128.to_be_bytes());
    let mut salt = [0u8; SFRAME_SALT_LEN];
    hk.expand(&salt_info, &mut salt)
        .expect("HKDF-SHA512 salt expand cannot fail");

    DerivedSFrameKey { kid, key, salt }
}

/// Computes the 12-byte SFrame AES-GCM nonce: `salt XOR (0x00000000 || u64be(ctr))`.
pub fn sframe_nonce(salt: &[u8; SFRAME_SALT_LEN], ctr: u64) -> [u8; SFRAME_SALT_LEN] {
    let mut nonce = *salt;
    let ctr_be = ctr.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= ctr_be[i];
    }
    nonce
}

fn build_sframe_aad(header: &[u8], metadata: &[u8], prefix: &[u8]) -> Vec<u8> {
    if prefix.is_empty() {
        let mut aad = Vec::with_capacity(header.len() + metadata.len());
        aad.extend_from_slice(header);
        aad.extend_from_slice(metadata);
        aad
    } else {
        let mut aad = Vec::with_capacity(header.len() + metadata.len() + prefix.len() + 1);
        aad.extend_from_slice(header);
        aad.extend_from_slice(metadata);
        aad.extend_from_slice(prefix);
        aad.push(prefix.len() as u8);
        aad
    }
}

/// Domain-separated media epoch root key bound to a verified Sender Key epoch.
pub struct MediaEpochKey {
    epoch: [u8; 4],
    gen: u64,
    sender_peer_id: String,
    ratchet_key_0: [u8; 32],
    cursor: std::sync::Mutex<(u32, Zeroizing<[u8; 32]>)>,
}

impl Clone for MediaEpochKey {
    fn clone(&self) -> Self {
        let cur = self
            .cursor
            .lock()
            .map(|g| (g.0, Zeroizing::new(*g.1)))
            .unwrap_or_else(|_| (0, Zeroizing::new(self.ratchet_key_0)));
        Self {
            epoch: self.epoch,
            gen: self.gen,
            sender_peer_id: self.sender_peer_id.clone(),
            ratchet_key_0: self.ratchet_key_0,
            cursor: std::sync::Mutex::new(cur),
        }
    }
}

impl Drop for MediaEpochKey {
    fn drop(&mut self) {
        self.ratchet_key_0.zeroize();
        if let Ok(mut g) = self.cursor.lock() {
            g.1.zeroize();
        }
    }
}

impl fmt::Debug for MediaEpochKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaEpochKey")
            .field("epoch", &to_hex(&self.epoch))
            .field("gen", &self.gen)
            .field("sender_peer_id", &self.sender_peer_id)
            .field("ratchet_key_0", &"<redacted>")
            .finish()
    }
}

/// Derives a `MediaEpochKey` from a room Sender Key's `media_epoch_secret` (`HMAC-SHA256(ck_0, 0x03)`).
#[allow(clippy::too_many_arguments)]
pub fn derive_media_epoch_key(
    cfg: &NamespaceConfig,
    room_id: &str,
    sender_peer_id: &str,
    epoch: [u8; 4],
    gen: u64,
    spk: &[u8; ED25519_PUB_LEN],
    member_commit: &[u8; 32],
    media_epoch_secret: &[u8; 32],
) -> Result<MediaEpochKey, CoreError> {
    if room_id.is_empty() {
        return Err(CoreError::InvalidInput("empty room_id"));
    }
    if !is_valid_peer_id(sender_peer_id) {
        return Err(CoreError::InvalidPeerId);
    }
    if gen == 0 {
        return Err(CoreError::InvalidInput("media epoch gen must be >= 1"));
    }
    let info = transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"room/sframe-media/v1",
        room_id.as_bytes(),
        sender_peer_id.as_bytes(),
        &epoch,
        &gen.to_be_bytes(),
        spk,
        member_commit,
    ]);
    let rk0 = hkdf_sha256_32(media_epoch_secret, cfg.namespace().as_bytes(), &info);
    Ok(MediaEpochKey {
        epoch,
        gen,
        sender_peer_id: sender_peer_id.to_string(),
        ratchet_key_0: *rk0,
        cursor: std::sync::Mutex::new((0, Zeroizing::new(*rk0))),
    })
}

impl MediaEpochKey {
    pub fn epoch(&self) -> [u8; 4] {
        self.epoch
    }

    pub fn gen(&self) -> u64 {
        self.gen
    }

    pub fn sender_peer_id(&self) -> &str {
        &self.sender_peer_id
    }

    /// Derives the RFC 9605 key & salt for `(ratchet_step, stream_slot)`.
    /// Advances in O(delta) from a cached forward cursor (max jump `4096` steps).
    pub fn derive_step_key(
        &self,
        ratchet_step: u32,
        stream_slot: u8,
    ) -> Result<DerivedSFrameKey, CoreError> {
        let kid = make_sframe_kid(self.epoch, ratchet_step, stream_slot)?;
        let mut rk = if let Ok(mut guard) = self.cursor.lock() {
            let (cur_step, ref mut cur_rk) = *guard;
            if ratchet_step == cur_step {
                Zeroizing::new(**cur_rk)
            } else if ratchet_step > cur_step && ratchet_step - cur_step <= MAX_DIRECT_STEP_DERIVE {
                let mut next_rk = Zeroizing::new(**cur_rk);
                for _ in cur_step..ratchet_step {
                    let n = media_step_next_rk(&next_rk);
                    next_rk.copy_from_slice(&n[..]);
                }
                *guard = (ratchet_step, Zeroizing::new(*next_rk));
                next_rk
            } else if ratchet_step < cur_step && ratchet_step <= MAX_DIRECT_STEP_DERIVE {
                let mut from0 = Zeroizing::new(self.ratchet_key_0);
                for _ in 0..ratchet_step {
                    let n = media_step_next_rk(&from0);
                    from0.copy_from_slice(&n[..]);
                }
                from0
            } else {
                return Err(CoreError::InvalidInput("ratchet_step exceeds direct derivation cap"));
            }
        } else {
            if ratchet_step > MAX_DIRECT_STEP_DERIVE {
                return Err(CoreError::InvalidInput("ratchet_step exceeds direct derivation cap"));
            }
            let mut from0 = Zeroizing::new(self.ratchet_key_0);
            for _ in 0..ratchet_step {
                let n = media_step_next_rk(&from0);
                from0.copy_from_slice(&n[..]);
            }
            from0
        };
        let base = media_step_base_key(&rk);
        rk.zeroize();
        Ok(derive_sframe_key_salt(&base, kid))
    }
}

/// Stateful per-track SFrame encryptor for one local sender stream slot.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SFrameSender {
    #[zeroize(skip)]
    stream_slot: u8,
    #[zeroize(skip)]
    sender_peer_id: Option<String>,
    #[zeroize(skip)]
    epoch: [u8; 4],
    #[zeroize(skip)]
    gen: u64,
    #[zeroize(skip)]
    max_gen: u64,
    #[zeroize(skip)]
    ratchet_step: u32,
    #[zeroize(skip)]
    ctr: u64,
    #[zeroize(skip)]
    active: bool,
    ratchet_key: [u8; 32],
    derived: Option<DerivedSFrameKey>,
}

impl fmt::Debug for SFrameSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SFrameSender")
            .field("stream_slot", &self.stream_slot)
            .field("active", &self.active)
            .field("gen", &self.gen)
            .field("ratchet_step", &self.ratchet_step)
            .field("ctr", &self.ctr)
            .field("keys", &"<redacted>")
            .finish()
    }
}

impl SFrameSender {
    pub fn new_empty(stream_slot: u8) -> Self {
        Self {
            stream_slot,
            sender_peer_id: None,
            epoch: [0u8; 4],
            gen: 0,
            max_gen: 0,
            ratchet_step: 0,
            ctr: 0,
            active: false,
            ratchet_key: [0u8; 32],
            derived: None,
        }
    }

    /// Creates a new encryptor for `stream_slot`.
    /// Callers MUST NOT construct two active `SFrameSender` instances for the same
    /// `(epoch_key, stream_slot)` pair, as both would start at counter `0` and reuse nonces.
    pub fn new(epoch_key: &MediaEpochKey, stream_slot: u8) -> Result<Self, CoreError> {
        let mut s = Self::new_empty(stream_slot);
        let _ = s.install_epoch(epoch_key)?;
        Ok(s)
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn stream_slot(&self) -> u8 {
        self.stream_slot
    }

    pub fn epoch(&self) -> [u8; 4] {
        self.epoch
    }

    pub fn gen(&self) -> u64 {
        self.gen
    }

    pub fn ratchet_step(&self) -> u32 {
        self.ratchet_step
    }

    pub fn ctr(&self) -> u64 {
        self.ctr
    }

    pub fn current_kid(&self) -> Option<u64> {
        self.derived.as_ref().map(|d| d.kid)
    }

    /// Installs a strictly newer `MediaEpochKey` for this sender, resetting `ratchet_step` and `ctr` to `0`.
    pub fn install_epoch(&mut self, epoch_key: &MediaEpochKey) -> Result<u64, CoreError> {
        if let Some(ref existing_peer) = self.sender_peer_id {
            if existing_peer != &epoch_key.sender_peer_id {
                return Err(CoreError::InvalidInput("sender_peer_id mismatch"));
            }
            if epoch_key.gen <= self.max_gen {
                return Err(CoreError::InvalidInput("media epoch gen must strictly increase"));
            }
        } else {
            self.sender_peer_id = Some(epoch_key.sender_peer_id.clone());
        }
        let kid = make_sframe_kid(epoch_key.epoch, 0, self.stream_slot)?;
        let base = media_step_base_key(&epoch_key.ratchet_key_0);
        let derived = derive_sframe_key_salt(&base, kid);

        self.ratchet_key.zeroize();
        self.ratchet_key.copy_from_slice(&epoch_key.ratchet_key_0);
        self.epoch = epoch_key.epoch;
        self.gen = epoch_key.gen;
        self.max_gen = epoch_key.gen;
        self.ratchet_step = 0;
        self.ctr = 0;
        self.derived = Some(derived);
        self.active = true;
        Ok(kid)
    }

    /// Ratchets the active media key forward by one step, zeroizing prior material and resetting `ctr`.
    pub fn ratchet_forward(&mut self) -> Result<u64, CoreError> {
        if !self.active {
            return Err(CoreError::InvalidInput("media sender has no active key"));
        }
        let next_step = self
            .ratchet_step
            .checked_add(1)
            .filter(|&s| s <= MAX_MEDIA_RATCHET_STEP)
            .ok_or(CoreError::CounterOverflow)?;
        let kid = make_sframe_kid(self.epoch, next_step, self.stream_slot)?;
        let next_rk = media_step_next_rk(&self.ratchet_key);
        let base = media_step_base_key(&next_rk);
        let derived = derive_sframe_key_salt(&base, kid);

        self.ratchet_key.zeroize();
        self.ratchet_key.copy_from_slice(&next_rk[..]);
        self.ratchet_step = next_step;
        self.ctr = 0;
        self.derived = Some(derived);
        Ok(kid)
    }

    /// Clears and zeroizes active key state while keeping the generation floor to prevent downgrades.
    pub fn clear(&mut self) {
        self.ratchet_key.zeroize();
        self.derived = None;
        self.active = false;
        self.ctr = 0;
        self.ratchet_step = 0;
    }

    /// Encrypts an encoded media frame (optionally keeping `unencrypted_prefix_bytes` in cleartext
    /// authenticated inside AAD alongside `metadata` and the SFrame header).
    pub fn seal(
        &mut self,
        frame: &[u8],
        metadata: &[u8],
        unencrypted_prefix_bytes: usize,
    ) -> Result<Vec<u8>, CoreError> {
        if !self.active {
            return Err(CoreError::InvalidInput("media sender has no active key"));
        }
        if frame.len() > MAX_MEDIA_FRAME_BYTES {
            return Err(CoreError::PayloadTooLarge);
        }
        if unencrypted_prefix_bytes > MAX_UNENCRYPTED_PREFIX_BYTES
            || (unencrypted_prefix_bytes > 0 && frame.len() <= unencrypted_prefix_bytes)
        {
            return Err(CoreError::InvalidInput("invalid unencrypted_prefix_bytes"));
        }
        if self.ctr >= MEDIA_AUTO_RATCHET_CTR {
            let _ = self.ratchet_forward()?;
        }
        let derived = self
            .derived
            .as_ref()
            .ok_or(CoreError::InvalidInput("media sender has no derived key"))?;
        let ctr = self.ctr;
        let header = encode_sframe_header(derived.kid, ctr);
        let prefix = &frame[..unencrypted_prefix_bytes];
        let payload = &frame[unencrypted_prefix_bytes..];

        let aad = build_sframe_aad(&header, metadata, prefix);

        let nonce = sframe_nonce(&derived.salt, ctr);
        let ct = aes256gcm_seal(&derived.key, &nonce, &aad, payload);
        self.ctr = self.ctr.checked_add(1).ok_or(CoreError::CounterOverflow)?;

        let mut out = Vec::with_capacity(prefix.len() + header.len() + ct.len());
        out.extend_from_slice(prefix);
        out.extend_from_slice(&header);
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

#[derive(Clone)]
struct ReplayBitmap {
    max_ctr: Option<u64>,
    window: [u64; 8],
}

impl ReplayBitmap {
    fn new() -> Self {
        Self {
            max_ctr: None,
            window: [0u64; 8],
        }
    }

    fn check(&self, ctr: u64) -> bool {
        let Some(max) = self.max_ctr else {
            return true;
        };
        if ctr > max {
            return true;
        }
        let diff = max - ctr;
        if diff >= MEDIA_REPLAY_WINDOW {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = diff % 64;
        (self.window[word] & (1u64 << bit)) == 0
    }

    fn commit(&mut self, ctr: u64) {
        let Some(max) = self.max_ctr else {
            self.max_ctr = Some(ctr);
            self.window = [0u64; 8];
            self.window[0] = 1;
            return;
        };
        if ctr > max {
            let shift = ctr - max;
            if shift >= MEDIA_REPLAY_WINDOW {
                self.window = [0u64; 8];
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = shift % 64;
                let mut next = [0u64; 8];
                for i in (word_shift..8).rev() {
                    let mut v = self.window[i - word_shift] << bit_shift;
                    if bit_shift > 0 && i > word_shift {
                        v |= self.window[i - word_shift - 1] >> (64 - bit_shift);
                    }
                    next[i] = v;
                }
                self.window = next;
            }
            self.window[0] |= 1;
            self.max_ctr = Some(ctr);
        } else {
            let diff = max - ctr;
            if diff < MEDIA_REPLAY_WINDOW {
                let word = (diff / 64) as usize;
                let bit = diff % 64;
                self.window[word] |= 1u64 << bit;
            }
        }
    }
}

struct StepWindow {
    step: u32,
    cipher: DerivedSFrameKey,
    replay: ReplayBitmap,
}

struct StreamSlotState {
    head_step: u32,
    head_next_rk: Zeroizing<[u8; 32]>,
    steps: VecDeque<StepWindow>,
}

impl StreamSlotState {
    fn push_step(&mut self, win: StepWindow) {
        if self.steps.len() >= MAX_RETAINED_MEDIA_STEPS {
            self.steps.pop_front();
        }
        self.steps.push_back(win);
    }
}

struct ReceiverEpochState {
    epoch: [u8; 4],
    ratchet_key_0: Zeroizing<[u8; 32]>,
    slots: BTreeMap<u8, StreamSlotState>,
}

impl Drop for ReceiverEpochState {
    fn drop(&mut self) {
        self.slots.clear();
        self.ratchet_key_0.zeroize();
    }
}

struct PriorReceiverEpoch {
    state: ReceiverEpochState,
    expires_at_ms: u64,
    remaining_frames: u32,
}

/// Stateful per-peer SFrame decryptor with bounded ratchet skipping, 512-packet replay windows,
/// multi-slot isolation, and single prior-epoch grace window.
pub struct SFrameReceiver {
    sender_peer_id: String,
    active: Option<ReceiverEpochState>,
    prior: Option<PriorReceiverEpoch>,
    max_gen: u64,
    retired_epochs: VecDeque<[u8; 4]>,
}

impl Drop for SFrameReceiver {
    fn drop(&mut self) {
        self.active = None;
        self.prior = None;
    }
}

impl fmt::Debug for SFrameReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SFrameReceiver")
            .field("sender_peer_id", &self.sender_peer_id)
            .field("has_active", &self.active.is_some())
            .field("has_prior", &self.prior.is_some())
            .field("max_gen", &self.max_gen)
            .finish()
    }
}

fn open_in_epoch(
    state: &mut ReceiverEpochState,
    step: u32,
    stream_slot: u8,
    kid: u64,
    ctr: u64,
    aad: &[u8],
    ct: &[u8],
) -> Option<Vec<u8>> {
    if step > MAX_MEDIA_RATCHET_STEP {
        return None;
    }
    // Case A: slot already initialized.
    if let Some(slot) = state.slots.get_mut(&stream_slot) {
        if step <= slot.head_step {
            let win = slot.steps.iter_mut().find(|w| w.step == step)?;
            if !win.replay.check(ctr) {
                return None;
            }
            let nonce = sframe_nonce(&win.cipher.salt, ctr);
            let pt = aes256gcm_open(&win.cipher.key, &nonce, aad, ct)?;
            win.replay.commit(ctr);
            return Some(pt.to_vec());
        }
        let gap = step - slot.head_step;
        if gap > MAX_MEDIA_RATCHET_SKIP {
            return None;
        }
        // Derive forward on a temporary zeroizing copy so auth failure mutates nothing.
        let mut rk = Zeroizing::new(*slot.head_next_rk);
        let mut saved: Vec<(u32, DerivedSFrameKey)> = Vec::new();
        for idx in (slot.head_step + 1)..step {
            if step - idx < MAX_RETAINED_MEDIA_STEPS as u32 {
                let b = media_step_base_key(&rk);
                let ikid = make_sframe_kid(state.epoch, idx, stream_slot).ok()?;
                saved.push((idx, derive_sframe_key_salt(&b, ikid)));
            }
            let next = media_step_next_rk(&rk);
            rk.copy_from_slice(&next[..]);
        }
        let target_base = media_step_base_key(&rk);
        let target_cipher = derive_sframe_key_salt(&target_base, kid);
        let after_rk = media_step_next_rk(&rk);

        let nonce = sframe_nonce(&target_cipher.salt, ctr);
        let pt = aes256gcm_open(&target_cipher.key, &nonce, aad, ct)?;

        for (idx, cipher) in saved {
            slot.push_step(StepWindow {
                step: idx,
                cipher,
                replay: ReplayBitmap::new(),
            });
        }
        let mut replay = ReplayBitmap::new();
        replay.commit(ctr);
        slot.push_step(StepWindow {
            step,
            cipher: target_cipher,
            replay,
        });
        slot.head_step = step;
        slot.head_next_rk = after_rk;
        return Some(pt.to_vec());
    }

    // Case B: brand-new stream slot. Do not allocate slot until AEAD succeeds.
    if state.slots.len() >= MAX_ACTIVE_STREAM_SLOTS || step > MAX_MEDIA_RATCHET_SKIP {
        return None;
    }
    let mut rk = Zeroizing::new(*state.ratchet_key_0);
    let mut saved: Vec<(u32, DerivedSFrameKey)> = Vec::new();
    for idx in 0..step {
        if step - idx < MAX_RETAINED_MEDIA_STEPS as u32 {
            let b = media_step_base_key(&rk);
            let ikid = make_sframe_kid(state.epoch, idx, stream_slot).ok()?;
            saved.push((idx, derive_sframe_key_salt(&b, ikid)));
        }
        let next = media_step_next_rk(&rk);
        rk.copy_from_slice(&next[..]);
    }
    let target_base = media_step_base_key(&rk);
    let target_cipher = derive_sframe_key_salt(&target_base, kid);
    let after_rk = media_step_next_rk(&rk);

    let nonce = sframe_nonce(&target_cipher.salt, ctr);
    let pt = aes256gcm_open(&target_cipher.key, &nonce, aad, ct)?;

    let mut new_slot = StreamSlotState {
        head_step: step,
        head_next_rk: after_rk,
        steps: VecDeque::with_capacity(MAX_RETAINED_MEDIA_STEPS),
    };
    for (idx, cipher) in saved {
        new_slot.push_step(StepWindow {
            step: idx,
            cipher,
            replay: ReplayBitmap::new(),
        });
    }
    let mut replay = ReplayBitmap::new();
    replay.commit(ctr);
    new_slot.push_step(StepWindow {
        step,
        cipher: target_cipher,
        replay,
    });
    state.slots.insert(stream_slot, new_slot);
    Some(pt.to_vec())
}

impl SFrameReceiver {
    pub fn new(sender_peer_id: impl Into<String>) -> Result<Self, CoreError> {
        let pid = sender_peer_id.into();
        if !is_valid_peer_id(&pid) {
            return Err(CoreError::InvalidPeerId);
        }
        Ok(Self {
            sender_peer_id: pid,
            active: None,
            prior: None,
            max_gen: 0,
            retired_epochs: VecDeque::new(),
        })
    }

    pub fn sender_peer_id(&self) -> &str {
        &self.sender_peer_id
    }

    pub fn active_epoch(&self) -> Option<[u8; 4]> {
        self.active.as_ref().map(|s| s.epoch)
    }

    pub fn max_gen(&self) -> u64 {
        self.max_gen
    }

    /// Installs a verified peer's `MediaEpochKey`. Requires strictly higher `gen` and non-retired `epoch`.
    /// When `purge_prior` is `true`, any prior epoch grace window is wiped immediately.
    pub fn install_epoch(
        &mut self,
        epoch_key: &MediaEpochKey,
        now_ms: u64,
        purge_prior: bool,
    ) -> Result<bool, CoreError> {
        if epoch_key.sender_peer_id != self.sender_peer_id {
            return Err(CoreError::InvalidInput("sender_peer_id mismatch"));
        }
        if epoch_key.gen <= self.max_gen {
            return Ok(false);
        }
        if self.retired_epochs.contains(&epoch_key.epoch) {
            return Ok(false);
        }
        if self
            .active
            .as_ref()
            .is_some_and(|a| a.epoch == epoch_key.epoch)
        {
            return Ok(false);
        }

        let old = self.active.take();
        if let Some(prev) = old {
            if self.retired_epochs.len() >= MAX_RETIRED_MEDIA_EPOCHS {
                self.retired_epochs.pop_front();
            }
            self.retired_epochs.push_back(prev.epoch);
            if purge_prior {
                self.prior = None;
                drop(prev);
            } else {
                self.prior = Some(PriorReceiverEpoch {
                    state: prev,
                    expires_at_ms: now_ms.saturating_add(MEDIA_PRIOR_EPOCH_GRACE_MS),
                    remaining_frames: MEDIA_PRIOR_EPOCH_MAX_FRAMES,
                });
            }
        } else if purge_prior {
            self.prior = None;
        }

        self.active = Some(ReceiverEpochState {
            epoch: epoch_key.epoch,
            ratchet_key_0: Zeroizing::new(epoch_key.ratchet_key_0),
            slots: BTreeMap::new(),
        });
        self.max_gen = epoch_key.gen;
        Ok(true)
    }

    /// Immediately wipes any retained prior epoch grace window.
    pub fn purge_prior_epochs(&mut self) {
        self.prior = None;
    }

    /// Wipes active and prior epoch keys while preserving `max_gen` and `retired_epochs`.
    pub fn clear(&mut self) {
        if let Some(prev) = self.active.take() {
            if self.retired_epochs.len() >= MAX_RETIRED_MEDIA_EPOCHS {
                self.retired_epochs.pop_front();
            }
            self.retired_epochs.push_back(prev.epoch);
        }
        self.prior = None;
    }

    /// Opens an SFrame-protected media frame, returning `prefix || plaintext` on success.
    pub fn open(
        &mut self,
        now_ms: u64,
        frame: &[u8],
        metadata: &[u8],
        unencrypted_prefix_bytes: usize,
    ) -> Option<Vec<u8>> {
        if self
            .prior
            .as_ref()
            .is_some_and(|p| now_ms >= p.expires_at_ms || p.remaining_frames == 0)
        {
            self.prior = None;
        }
        if frame.len() > MAX_MEDIA_FRAME_BYTES + MAX_SFRAME_HEADER_LEN + SFRAME_TAG_LEN
            || unencrypted_prefix_bytes > MAX_UNENCRYPTED_PREFIX_BYTES
        {
            return None;
        }
        if frame.len() <= unencrypted_prefix_bytes + SFRAME_TAG_LEN {
            return None;
        }
        let prefix = &frame[..unencrypted_prefix_bytes];
        let after_prefix = &frame[unencrypted_prefix_bytes..];
        let hdr = decode_sframe_header(after_prefix)?;
        let header_bytes = &after_prefix[..hdr.encoded_len];
        let ct = &after_prefix[hdr.encoded_len..];
        if ct.len() < SFRAME_TAG_LEN
            || (unencrypted_prefix_bytes > 0 && ct.len() == SFRAME_TAG_LEN)
            || prefix.len() + (ct.len() - SFRAME_TAG_LEN) > MAX_MEDIA_FRAME_BYTES
        {
            return None;
        }
        let (epoch, step, stream_slot) = split_sframe_kid(hdr.kid);

        let aad = build_sframe_aad(header_bytes, metadata, prefix);

        let pt = if self.active.as_ref().is_some_and(|a| a.epoch == epoch) {
            let active = self.active.as_mut()?;
            open_in_epoch(active, step, stream_slot, hdr.kid, hdr.ctr, &aad, ct)?
        } else if self.prior.as_ref().is_some_and(|p| p.state.epoch == epoch) {
            let prior = self.prior.as_mut()?;
            let out = open_in_epoch(
                &mut prior.state,
                step,
                stream_slot,
                hdr.kid,
                hdr.ctr,
                &aad,
                ct,
            )?;
            prior.remaining_frames = prior.remaining_frames.saturating_sub(1);
            if prior.remaining_frames == 0 {
                self.prior = None;
            }
            out
        } else {
            return None;
        };

        let mut out = Vec::with_capacity(prefix.len() + pt.len());
        out.extend_from_slice(prefix);
        out.extend_from_slice(&pt);
        Some(out)
    }
}
