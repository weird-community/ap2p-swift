use std::collections::{BTreeMap, BTreeSet, VecDeque};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use crate::config::NamespaceConfig;
use crate::error::CoreError;
use crate::identity::{fingerprint, Fingerprint};
use crate::json_guard::{check_json_depth, DEFAULT_MAX_JSON_DEPTH};
use crate::pq::{
    ed25519_verify, mldsa65_verify, ED25519_PUB_LEN, ED25519_SIG_LEN, MLDSA65_PUB_LEN,
    MLDSA65_SIG_LEN,
};
use crate::transcript::{transcript_hash, transcript_hash_512};

/// Authorized for room identity assertions and Sender-Key signatures.
pub const CAP_ROOM: u32 = 0x01;
/// Authorized for 1:1 session bundles.
pub const CAP_SESSION: u32 = 0x02;
/// Authorized for mailbox-scoped delegated identity operations.
pub const CAP_MAILBOX: u32 = 0x04;
/// Union of all defined delegation capabilities.
pub const CAP_ALL: u32 = CAP_ROOM | CAP_SESSION | CAP_MAILBOX;

/// Maximum UTF-8 byte length of a device label.
pub const MAX_DEVICE_LABEL_BYTES: usize = 64;
/// Maximum exact integer value representable in IEEE-754 double precision (`2^53 - 1`).
pub const MAX_SAFE_JSON_UINT: u64 = 9_007_199_254_740_991;
/// Clock-skew tolerance on `issued_at` when enforcing delegation time windows.
pub const MAX_DELEGATION_CLOCK_SKEW_S: u64 = 300;
/// Maximum number of user-pinned root identities retained in `RevocationStore`.
pub const MAX_PINNED_ROOTS: usize = 256;
/// Maximum number of automatically pinned root identities retained in `RevocationStore`.
pub const MAX_AUTO_PINNED_ROOTS: usize = 256;
/// Maximum number of unpinned root identities retained in `RevocationStore`.
pub const MAX_UNPINNED_ROOTS: usize = 1024;
/// Maximum number of individual revoked devices or serials stored per root identity.
pub const MAX_REVOKED_ITEMS_PER_ROOT: usize = 256;
/// Global maximum number of compacted tombstones retained across all roots.
pub const MAX_TOTAL_TOMBSTONES: usize = 2048;
/// Maximum number of compacted tombstones retained across all unpinned roots.
pub const MAX_UNPINNED_TOTAL_TOMBSTONES: usize = 1024;
/// Maximum number of compacted tombstones retained per unpinned root identity.
pub const MAX_UNPINNED_TOMBSTONES_PER_ROOT: usize = 16;
/// Maximum serialized JSON byte size accepted by `RevocationStore::from_json`.
pub const MAX_STORE_JSON_BYTES: usize = 16 * 1024 * 1024;

/// Device proof-of-possession pairing request sent to the root identity holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceLinkRequest {
    pub v: u8,
    pub device_ed_pub: String,
    pub device_mldsa_pub: String,
    pub device_label: String,
    pub challenge_nonce: String,
    pub pop_ed_sig: String,
    pub pop_mldsa_sig: String,
}

/// Single-hop hybrid-signed certificate delegating authority from a root identity
/// to one per-device `HybridIdentity` subkey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationCert {
    pub v: u8,
    pub root_ed_pub: String,
    pub root_mldsa_pub: String,
    pub device_ed_pub: String,
    pub device_mldsa_pub: String,
    pub device_label: String,
    pub serial: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub capabilities: u32,
    pub root_ed_sig: String,
    pub root_mldsa_sig: String,
}

/// Verified delegation metadata surfaced to applications on peers and sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerDelegationInfo {
    pub root: Fingerprint,
    pub device: Fingerprint,
    pub device_label: String,
    pub serial: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub capabilities: u32,
}

/// Monotonic hybrid-signed revocation tombstone issued by a root identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationTombstone {
    pub v: u8,
    pub root_ed_pub: String,
    pub root_mldsa_pub: String,
    pub rev_seq: u64,
    pub issued_at: u64,
    pub revoked_device_hex: Option<String>,
    pub revoked_serial: Option<u64>,
    pub min_valid_serial: u64,
    pub root_ed_sig: String,
    pub root_mldsa_sig: String,
}

fn req_obj_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)?.as_str().map(str::to_string)
}

fn req_obj_u64(obj: &Map<String, Value>, key: &str) -> Option<u64> {
    obj.get(key)?.as_u64()
}

fn opt_obj_str(obj: &Map<String, Value>, key: &str) -> Option<Option<String>> {
    match obj.get(key) {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(s)) => Some(Some(s.clone())),
        _ => None,
    }
}

fn opt_obj_u64(obj: &Map<String, Value>, key: &str) -> Option<Option<u64>> {
    match obj.get(key) {
        None | Some(Value::Null) => Some(None),
        Some(v) => v.as_u64().map(Some),
    }
}

fn fp_to_value(fp: &Fingerprint) -> Value {
    let mut m = Map::new();
    m.insert("hex".into(), Value::String(fp.hex.clone()));
    m.insert("emoji".into(), Value::String(fp.emoji.clone()));
    Value::Object(m)
}

fn fp_from_value(v: &Value) -> Option<Fingerprint> {
    let o = v.as_object()?;
    Some(Fingerprint {
        hex: req_obj_str(o, "hex")?,
        emoji: req_obj_str(o, "emoji")?,
    })
}

impl DeviceLinkRequest {
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("v".into(), Value::from(self.v));
        m.insert("device_ed_pub".into(), Value::String(self.device_ed_pub.clone()));
        m.insert("device_mldsa_pub".into(), Value::String(self.device_mldsa_pub.clone()));
        m.insert("device_label".into(), Value::String(self.device_label.clone()));
        m.insert("challenge_nonce".into(), Value::String(self.challenge_nonce.clone()));
        m.insert("pop_ed_sig".into(), Value::String(self.pop_ed_sig.clone()));
        m.insert("pop_mldsa_sig".into(), Value::String(self.pop_mldsa_sig.clone()));
        Value::Object(m)
    }

    pub fn from_value(v: &Value) -> Option<Self> {
        let o = v.as_object()?;
        Some(Self {
            v: u8::try_from(req_obj_u64(o, "v")?).ok()?,
            device_ed_pub: req_obj_str(o, "device_ed_pub")?,
            device_mldsa_pub: req_obj_str(o, "device_mldsa_pub")?,
            device_label: req_obj_str(o, "device_label")?,
            challenge_nonce: req_obj_str(o, "challenge_nonce")?,
            pop_ed_sig: req_obj_str(o, "pop_ed_sig")?,
            pop_mldsa_sig: req_obj_str(o, "pop_mldsa_sig")?,
        })
    }

    pub fn from_json_str(s: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(s).ok()?;
        Self::from_value(&v)
    }
}

impl DelegationCert {
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("v".into(), Value::from(self.v));
        m.insert("root_ed_pub".into(), Value::String(self.root_ed_pub.clone()));
        m.insert("root_mldsa_pub".into(), Value::String(self.root_mldsa_pub.clone()));
        m.insert("device_ed_pub".into(), Value::String(self.device_ed_pub.clone()));
        m.insert("device_mldsa_pub".into(), Value::String(self.device_mldsa_pub.clone()));
        m.insert("device_label".into(), Value::String(self.device_label.clone()));
        m.insert("serial".into(), Value::from(self.serial));
        m.insert("issued_at".into(), Value::from(self.issued_at));
        m.insert("expires_at".into(), Value::from(self.expires_at));
        m.insert("capabilities".into(), Value::from(self.capabilities));
        m.insert("root_ed_sig".into(), Value::String(self.root_ed_sig.clone()));
        m.insert("root_mldsa_sig".into(), Value::String(self.root_mldsa_sig.clone()));
        Value::Object(m)
    }

    pub fn from_value(v: &Value) -> Option<Self> {
        let o = v.as_object()?;
        Some(Self {
            v: u8::try_from(req_obj_u64(o, "v")?).ok()?,
            root_ed_pub: req_obj_str(o, "root_ed_pub")?,
            root_mldsa_pub: req_obj_str(o, "root_mldsa_pub")?,
            device_ed_pub: req_obj_str(o, "device_ed_pub")?,
            device_mldsa_pub: req_obj_str(o, "device_mldsa_pub")?,
            device_label: req_obj_str(o, "device_label")?,
            serial: req_obj_u64(o, "serial")?,
            issued_at: req_obj_u64(o, "issued_at")?,
            expires_at: req_obj_u64(o, "expires_at")?,
            capabilities: u32::try_from(req_obj_u64(o, "capabilities")?).ok()?,
            root_ed_sig: req_obj_str(o, "root_ed_sig")?,
            root_mldsa_sig: req_obj_str(o, "root_mldsa_sig")?,
        })
    }

    pub fn from_json_str(s: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(s).ok()?;
        Self::from_value(&v)
    }
}

impl PeerDelegationInfo {
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("root".into(), fp_to_value(&self.root));
        m.insert("device".into(), fp_to_value(&self.device));
        m.insert("device_label".into(), Value::String(self.device_label.clone()));
        m.insert("serial".into(), Value::from(self.serial));
        m.insert("issued_at".into(), Value::from(self.issued_at));
        m.insert("expires_at".into(), Value::from(self.expires_at));
        m.insert("capabilities".into(), Value::from(self.capabilities));
        Value::Object(m)
    }

    pub fn from_value(v: &Value) -> Option<Self> {
        let o = v.as_object()?;
        Some(Self {
            root: fp_from_value(o.get("root")?)?,
            device: fp_from_value(o.get("device")?)?,
            device_label: req_obj_str(o, "device_label")?,
            serial: req_obj_u64(o, "serial")?,
            issued_at: req_obj_u64(o, "issued_at")?,
            expires_at: req_obj_u64(o, "expires_at")?,
            capabilities: u32::try_from(req_obj_u64(o, "capabilities")?).ok()?,
        })
    }
}

impl RevocationTombstone {
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("v".into(), Value::from(self.v));
        m.insert("root_ed_pub".into(), Value::String(self.root_ed_pub.clone()));
        m.insert("root_mldsa_pub".into(), Value::String(self.root_mldsa_pub.clone()));
        m.insert("rev_seq".into(), Value::from(self.rev_seq));
        m.insert("issued_at".into(), Value::from(self.issued_at));
        if let Some(ref d) = self.revoked_device_hex {
            m.insert("revoked_device_hex".into(), Value::String(d.clone()));
        }
        if let Some(s) = self.revoked_serial {
            m.insert("revoked_serial".into(), Value::from(s));
        }
        m.insert("min_valid_serial".into(), Value::from(self.min_valid_serial));
        m.insert("root_ed_sig".into(), Value::String(self.root_ed_sig.clone()));
        m.insert("root_mldsa_sig".into(), Value::String(self.root_mldsa_sig.clone()));
        Value::Object(m)
    }

    pub fn from_value(v: &Value) -> Option<Self> {
        let o = v.as_object()?;
        Some(Self {
            v: u8::try_from(req_obj_u64(o, "v")?).ok()?,
            root_ed_pub: req_obj_str(o, "root_ed_pub")?,
            root_mldsa_pub: req_obj_str(o, "root_mldsa_pub")?,
            rev_seq: req_obj_u64(o, "rev_seq")?,
            issued_at: req_obj_u64(o, "issued_at")?,
            revoked_device_hex: opt_obj_str(o, "revoked_device_hex")?,
            revoked_serial: opt_obj_u64(o, "revoked_serial")?,
            min_valid_serial: req_obj_u64(o, "min_valid_serial")?,
            root_ed_sig: req_obj_str(o, "root_ed_sig")?,
            root_mldsa_sig: req_obj_str(o, "root_mldsa_sig")?,
        })
    }

    pub fn from_json_str(s: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(s).ok()?;
        Self::from_value(&v)
    }
}

macro_rules! impl_value_serde {
    ($ty:ty) => {
        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.to_value().serialize(serializer)
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let v = Value::deserialize(deserializer)?;
                Self::from_value(&v).ok_or_else(|| serde::de::Error::custom("invalid value"))
            }
        }
    };
}

impl_value_serde!(DeviceLinkRequest);
impl_value_serde!(DelegationCert);
impl_value_serde!(PeerDelegationInfo);
impl_value_serde!(RevocationTombstone);

pub fn decode_b64url_exact<const N: usize>(s: &str) -> Option<[u8; N]> {
    URL_SAFE_NO_PAD.decode(s).ok()?.try_into().ok()
}

pub fn decode_std_b64_exact<const N: usize>(s: &str) -> Option<[u8; N]> {
    STANDARD.decode(s).ok()?.try_into().ok()
}

pub fn is_valid_fingerprint_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decode_fingerprint_hex(s: &str) -> Option<[u8; 32]> {
    if !is_valid_fingerprint_hex(s) {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = s.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Validates a human-readable device label (`0..=64` UTF-8 bytes, no control or bidi/zero-width/tag chars).
pub fn validate_device_label(label: &str) -> bool {
    label.len() <= MAX_DEVICE_LABEL_BYTES
        && !label.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{00AD}'
                        | '\u{061C}'
                        | '\u{180E}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2060}'..='\u{206F}'
                        | '\u{FEFF}'
                        | '\u{FFF9}'..='\u{FFFB}'
                        | '\u{E0000}'..='\u{E007F}'
                )
        })
}

pub fn validate_capabilities(capabilities: u32) -> bool {
    capabilities != 0 && (capabilities & !CAP_ALL) == 0
}

pub fn device_pop_msg(
    cfg: &NamespaceConfig,
    device_ed_pub: &[u8; ED25519_PUB_LEN],
    device_mldsa_pub: &[u8; MLDSA65_PUB_LEN],
    device_label: &str,
    challenge_nonce: &[u8; 16],
) -> [u8; 32] {
    transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"device-pop/v1",
        device_ed_pub,
        device_mldsa_pub,
        device_label.as_bytes(),
        challenge_nonce,
    ])
}

#[allow(clippy::too_many_arguments)]
pub fn delegation_signing_msg(
    cfg: &NamespaceConfig,
    root_ed_pub: &[u8; ED25519_PUB_LEN],
    root_mldsa_pub: &[u8; MLDSA65_PUB_LEN],
    device_ed_pub: &[u8; ED25519_PUB_LEN],
    device_mldsa_pub: &[u8; MLDSA65_PUB_LEN],
    device_label: &str,
    serial: u64,
    issued_at: u64,
    expires_at: u64,
    capabilities: u32,
) -> [u8; 32] {
    transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"delegation/v1",
        root_ed_pub,
        root_mldsa_pub,
        device_ed_pub,
        device_mldsa_pub,
        device_label.as_bytes(),
        &serial.to_be_bytes(),
        &issued_at.to_be_bytes(),
        &expires_at.to_be_bytes(),
        &capabilities.to_be_bytes(),
    ])
}

#[allow(clippy::too_many_arguments)]
pub fn revocation_signing_msg(
    cfg: &NamespaceConfig,
    root_ed_pub: &[u8; ED25519_PUB_LEN],
    root_mldsa_pub: &[u8; MLDSA65_PUB_LEN],
    rev_seq: u64,
    issued_at: u64,
    revoked_device_bytes: &[u8],
    revoked_serial_or_0: u64,
    min_valid_serial: u64,
) -> [u8; 32] {
    transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"revocation/v1",
        root_ed_pub,
        root_mldsa_pub,
        &rev_seq.to_be_bytes(),
        &issued_at.to_be_bytes(),
        revoked_device_bytes,
        &revoked_serial_or_0.to_be_bytes(),
        &min_valid_serial.to_be_bytes(),
    ])
}

/// Verifies a `DeviceLinkRequest`'s hybrid proof-of-possession signatures.
pub fn verify_device_link_request(
    cfg: &NamespaceConfig,
    req: &DeviceLinkRequest,
) -> Option<([u8; ED25519_PUB_LEN], [u8; MLDSA65_PUB_LEN], [u8; 16])> {
    if req.v != 1 || !validate_device_label(&req.device_label) {
        return None;
    }
    let dev_ed: [u8; ED25519_PUB_LEN] = decode_b64url_exact(&req.device_ed_pub)?;
    let dev_ml: [u8; MLDSA65_PUB_LEN] = decode_b64url_exact(&req.device_mldsa_pub)?;
    let nonce: [u8; 16] = decode_b64url_exact(&req.challenge_nonce)?;
    let ed_sig: [u8; ED25519_SIG_LEN] = decode_std_b64_exact(&req.pop_ed_sig)?;
    let ml_sig: [u8; MLDSA65_SIG_LEN] = decode_std_b64_exact(&req.pop_mldsa_sig)?;
    let msg = device_pop_msg(cfg, &dev_ed, &dev_ml, &req.device_label, &nonce);
    if !ed25519_verify(&dev_ed, &msg, &ed_sig) {
        return None;
    }
    if !mldsa65_verify(&dev_ml, &msg, &ml_sig) {
        return None;
    }
    Some((dev_ed, dev_ml, nonce))
}

/// Computes the 60-digit (12 × 5 decimal digits) out-of-band pairing safety number
/// binding the root identity public keys and the verified `DeviceLinkRequest`.
pub fn pairing_safety_number(
    cfg: &NamespaceConfig,
    root_ed_pub: &[u8; ED25519_PUB_LEN],
    root_mldsa_pub: &[u8; MLDSA65_PUB_LEN],
    req: &DeviceLinkRequest,
) -> Result<Vec<String>, CoreError> {
    let (dev_ed, dev_ml, nonce) = verify_device_link_request(cfg, req)
        .ok_or(CoreError::InvalidInput("invalid device link request"))?;
    let digest = transcript_hash_512(&[
        cfg.namespace().as_bytes(),
        b"device-pair/safety/v1",
        root_ed_pub,
        root_mldsa_pub,
        &dev_ed,
        &dev_ml,
        req.device_label.as_bytes(),
        &nonce,
    ]);
    Ok((0..12)
        .map(|g| {
            let mut n: u64 = 0;
            for &byte in &digest[g * 5..g * 5 + 5] {
                n = (n << 8) | u64::from(byte);
            }
            format!("{:05}", n % 100_000)
        })
        .collect())
}

/// Computes the canonical 32-byte hash over decoded raw certificate bytes
/// (including both root signature byte arrays).
pub fn delegation_cert_hash(cfg: &NamespaceConfig, cert: &DelegationCert) -> Option<[u8; 32]> {
    if cert.v != 1
        || !validate_device_label(&cert.device_label)
        || cert.serial == 0
        || cert.serial > MAX_SAFE_JSON_UINT
        || cert.issued_at == 0
        || cert.issued_at > MAX_SAFE_JSON_UINT
        || cert.expires_at <= cert.issued_at
        || cert.expires_at > MAX_SAFE_JSON_UINT
        || !validate_capabilities(cert.capabilities)
    {
        return None;
    }
    let root_ed: [u8; ED25519_PUB_LEN] = decode_b64url_exact(&cert.root_ed_pub)?;
    let root_ml: [u8; MLDSA65_PUB_LEN] = decode_b64url_exact(&cert.root_mldsa_pub)?;
    let dev_ed: [u8; ED25519_PUB_LEN] = decode_b64url_exact(&cert.device_ed_pub)?;
    let dev_ml: [u8; MLDSA65_PUB_LEN] = decode_b64url_exact(&cert.device_mldsa_pub)?;
    let root_ed_sig: [u8; ED25519_SIG_LEN] = decode_std_b64_exact(&cert.root_ed_sig)?;
    let root_ml_sig: [u8; MLDSA65_SIG_LEN] = decode_std_b64_exact(&cert.root_mldsa_sig)?;
    Some(transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"delegation-hash/v1",
        &root_ed,
        &root_ml,
        &dev_ed,
        &dev_ml,
        cert.device_label.as_bytes(),
        &cert.serial.to_be_bytes(),
        &cert.issued_at.to_be_bytes(),
        &cert.expires_at.to_be_bytes(),
        &cert.capabilities.to_be_bytes(),
        &root_ed_sig,
        &root_ml_sig,
    ]))
}

pub type VerifiedDelegation = (
    PeerDelegationInfo,
    [u8; ED25519_PUB_LEN],
    [u8; MLDSA65_PUB_LEN],
    [u8; ED25519_PUB_LEN],
    [u8; MLDSA65_PUB_LEN],
    [u8; 32],
);

/// Verifies a `DelegationCert`'s structure, key separation, capability mask, optional time window,
/// optional revocation state, and both hybrid root signatures (`Ed25519 + ML-DSA-65`).
pub fn verify_delegation_cert(
    cfg: &NamespaceConfig,
    cert: &DelegationCert,
    required_cap: u32,
    now_unix_s: Option<u64>,
    revocations: Option<&RevocationStore>,
) -> Option<VerifiedDelegation> {
    if cert.v != 1
        || !validate_device_label(&cert.device_label)
        || cert.serial == 0
        || cert.serial > MAX_SAFE_JSON_UINT
        || cert.issued_at == 0
        || cert.issued_at > MAX_SAFE_JSON_UINT
        || cert.expires_at <= cert.issued_at
        || cert.expires_at > MAX_SAFE_JSON_UINT
        || !validate_capabilities(cert.capabilities)
    {
        return None;
    }
    if !validate_capabilities(required_cap) || (cert.capabilities & required_cap) != required_cap {
        return None;
    }
    if let Some(now) = now_unix_s {
        if now.saturating_add(MAX_DELEGATION_CLOCK_SKEW_S) < cert.issued_at || now >= cert.expires_at
        {
            return None;
        }
    }
    let root_ed: [u8; ED25519_PUB_LEN] = decode_b64url_exact(&cert.root_ed_pub)?;
    let root_ml: [u8; MLDSA65_PUB_LEN] = decode_b64url_exact(&cert.root_mldsa_pub)?;
    let dev_ed: [u8; ED25519_PUB_LEN] = decode_b64url_exact(&cert.device_ed_pub)?;
    let dev_ml: [u8; MLDSA65_PUB_LEN] = decode_b64url_exact(&cert.device_mldsa_pub)?;
    // Reject self-delegation and partial key overlap across root and device.
    if root_ed == dev_ed || root_ml == dev_ml {
        return None;
    }
    let root_ed_sig: [u8; ED25519_SIG_LEN] = decode_std_b64_exact(&cert.root_ed_sig)?;
    let root_ml_sig: [u8; MLDSA65_SIG_LEN] = decode_std_b64_exact(&cert.root_mldsa_sig)?;
    let msg = delegation_signing_msg(
        cfg,
        &root_ed,
        &root_ml,
        &dev_ed,
        &dev_ml,
        &cert.device_label,
        cert.serial,
        cert.issued_at,
        cert.expires_at,
        cert.capabilities,
    );
    if !ed25519_verify(&root_ed, &msg, &root_ed_sig) {
        return None;
    }
    if !mldsa65_verify(&root_ml, &msg, &root_ml_sig) {
        return None;
    }
    let root_fp = fingerprint(&root_ed, &root_ml);
    let dev_fp = fingerprint(&dev_ed, &dev_ml);
    if let Some(store) = revocations {
        if store.is_delegation_fields_revoked(&root_fp.hex, &dev_fp.hex, cert.serial)
            || !store.can_record_revocation(&root_fp.hex)
        {
            return None;
        }
    }
    let cert_hash = transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"delegation-hash/v1",
        &root_ed,
        &root_ml,
        &dev_ed,
        &dev_ml,
        cert.device_label.as_bytes(),
        &cert.serial.to_be_bytes(),
        &cert.issued_at.to_be_bytes(),
        &cert.expires_at.to_be_bytes(),
        &cert.capabilities.to_be_bytes(),
        &root_ed_sig,
        &root_ml_sig,
    ]);
    let info = PeerDelegationInfo {
        root: root_fp,
        device: dev_fp,
        device_label: cert.device_label.clone(),
        serial: cert.serial,
        issued_at: cert.issued_at,
        expires_at: cert.expires_at,
        capabilities: cert.capabilities,
    };
    Some((info, root_ed, root_ml, dev_ed, dev_ml, cert_hash))
}

/// Verifies a `RevocationTombstone`'s structure and hybrid root signatures.
pub fn verify_revocation_tombstone(
    cfg: &NamespaceConfig,
    tombstone: &RevocationTombstone,
) -> Option<Fingerprint> {
    if tombstone.v != 1
        || tombstone.rev_seq == 0
        || tombstone.rev_seq > MAX_SAFE_JSON_UINT
        || tombstone.issued_at == 0
        || tombstone.issued_at > MAX_SAFE_JSON_UINT
        || tombstone.min_valid_serial == 0
        || tombstone.min_valid_serial > MAX_SAFE_JSON_UINT
    {
        return None;
    }
    if tombstone
        .revoked_serial
        .is_some_and(|s| s == 0 || s > MAX_SAFE_JSON_UINT)
    {
        return None;
    }
    if tombstone.revoked_device_hex.is_none()
        && tombstone.revoked_serial.is_none()
        && tombstone.min_valid_serial == 1
    {
        return None;
    }
    let root_ed: [u8; ED25519_PUB_LEN] = decode_b64url_exact(&tombstone.root_ed_pub)?;
    let root_ml: [u8; MLDSA65_PUB_LEN] = decode_b64url_exact(&tombstone.root_mldsa_pub)?;
    let root_fp = fingerprint(&root_ed, &root_ml);
    let dev_bytes_storage: [u8; 32];
    let dev_bytes: &[u8] = match tombstone.revoked_device_hex.as_deref() {
        Some(hex) => {
            if hex == root_fp.hex {
                return None;
            }
            dev_bytes_storage = decode_fingerprint_hex(hex)?;
            &dev_bytes_storage
        }
        None => &[],
    };
    let ed_sig: [u8; ED25519_SIG_LEN] = decode_std_b64_exact(&tombstone.root_ed_sig)?;
    let ml_sig: [u8; MLDSA65_SIG_LEN] = decode_std_b64_exact(&tombstone.root_mldsa_sig)?;
    let msg = revocation_signing_msg(
        cfg,
        &root_ed,
        &root_ml,
        tombstone.rev_seq,
        tombstone.issued_at,
        dev_bytes,
        tombstone.revoked_serial.unwrap_or(0),
        tombstone.min_valid_serial,
    );
    if !ed25519_verify(&root_ed, &msg, &ed_sig) {
        return None;
    }
    if !mldsa65_verify(&root_ml, &msg, &ml_sig) {
        return None;
    }
    Some(root_fp)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RootRevocationState {
    min_valid_serial: u64,
    device_saturated: bool,
    serial_saturated: bool,
    max_overflow_serial: u64,
    revoked_devices: BTreeSet<String>,
    revoked_serials: BTreeSet<u64>,
    tombstones: Vec<RevocationTombstone>,
}

impl RootRevocationState {
    fn new() -> Self {
        Self {
            min_valid_serial: 1,
            device_saturated: false,
            serial_saturated: false,
            max_overflow_serial: 0,
            revoked_devices: BTreeSet::new(),
            revoked_serials: BTreeSet::new(),
            tombstones: Vec::new(),
        }
    }

    fn is_saturated(&self) -> bool {
        self.device_saturated || self.serial_saturated
    }

    fn saturate_without_witnesses(&mut self) {
        self.device_saturated = true;
        self.serial_saturated = false;
        self.max_overflow_serial = 0;
        self.revoked_devices.clear();
        self.revoked_serials.clear();
        self.tombstones.clear();
    }

    fn is_revoked(&self, device_hex: &str, serial: u64) -> bool {
        self.is_saturated()
            || serial < self.min_valid_serial
            || self.revoked_devices.contains(device_hex)
            || self.revoked_serials.contains(&serial)
    }

    fn compact_tombstones(&mut self) {
        let floor = self.min_valid_serial;
        let fallback = self.tombstones.first().cloned();
        let mut seen_devs = BTreeSet::new();
        let mut seen_sers = BTreeSet::new();
        let mut kept_floor = false;
        let mut kept = Vec::new();
        for t in self.tombstones.drain(..) {
            let keep_dev = t
                .revoked_device_hex
                .as_ref()
                .is_some_and(|d| self.revoked_devices.contains(d) && seen_devs.insert(d.clone()));
            let keep_ser = t.revoked_serial.is_some_and(|s| {
                s >= floor && self.revoked_serials.contains(&s) && seen_sers.insert(s)
            });
            let keep_floor = !kept_floor && t.min_valid_serial == floor;
            if keep_dev || keep_ser || keep_floor {
                if keep_floor {
                    kept_floor = true;
                }
                kept.push(t);
            }
        }
        if self.is_saturated() && kept.is_empty() {
            if let Some(fb) = fallback {
                kept.push(fb);
            }
        }
        self.tombstones = kept;
    }

    fn apply_tombstone(&mut self, tombstone: &RevocationTombstone) -> bool {
        let next_min = self.min_valid_serial.max(tombstone.min_valid_serial);
        let raises_min = next_min > self.min_valid_serial;
        if raises_min {
            self.min_valid_serial = next_min;
            self.revoked_serials.retain(|&s| s >= next_min);
            if self.serial_saturated && next_min > self.max_overflow_serial {
                self.serial_saturated = false;
            }
        }
        let adds_dev = tombstone
            .revoked_device_hex
            .as_ref()
            .is_some_and(|d| !self.revoked_devices.contains(d));
        let adds_ser = tombstone
            .revoked_serial
            .is_some_and(|s| s >= self.min_valid_serial && !self.revoked_serials.contains(&s));

        if self.device_saturated {
            if raises_min {
                self.tombstones.push(tombstone.clone());
                self.compact_tombstones();
                return true;
            }
            return false;
        }
        if !raises_min && !adds_dev && !adds_ser {
            return false;
        }

        let dev_overflow = adds_dev && self.revoked_devices.len() >= MAX_REVOKED_ITEMS_PER_ROOT;
        let ser_overflow = !self.serial_saturated
            && adds_ser
            && self.revoked_serials.len() >= MAX_REVOKED_ITEMS_PER_ROOT;
        if dev_overflow {
            self.device_saturated = true;
            self.tombstones.push(tombstone.clone());
            self.compact_tombstones();
            return true;
        }
        if adds_dev {
            if let Some(ref d) = tombstone.revoked_device_hex {
                self.revoked_devices.insert(d.clone());
            }
        }
        if self.serial_saturated {
            if let Some(s) = tombstone.revoked_serial {
                if s > self.max_overflow_serial {
                    self.max_overflow_serial = s;
                }
            }
            if !raises_min && !adds_dev {
                return false;
            }
            self.tombstones.push(tombstone.clone());
            self.compact_tombstones();
            return true;
        }
        if ser_overflow {
            self.serial_saturated = true;
            if let Some(s) = tombstone.revoked_serial {
                self.max_overflow_serial = self.max_overflow_serial.max(s);
            }
            self.tombstones.push(tombstone.clone());
            self.compact_tombstones();
            return true;
        }
        if let Some(s) = tombstone.revoked_serial {
            if s >= self.min_valid_serial {
                self.revoked_serials.insert(s);
            }
        }
        self.tombstones.push(tombstone.clone());
        self.compact_tombstones();
        true
    }
}

/// Bounded, monotonic, flood-safe store of verified `RevocationTombstone`s.
#[derive(Clone, Debug, Default)]
pub struct RevocationStore {
    generation: u64,
    local_root: Option<String>,
    pinned_roots: BTreeSet<String>,
    auto_pinned_roots: VecDeque<String>,
    known_roots: VecDeque<String>,
    entries: BTreeMap<String, RootRevocationState>,
}

impl PartialEq for RevocationStore {
    fn eq(&self, other: &Self) -> bool {
        self.local_root == other.local_root
            && self.pinned_roots == other.pinned_roots
            && self.auto_pinned_roots == other.auto_pinned_roots
            && self.known_roots == other.known_roots
            && self.entries == other.entries
    }
}

impl Eq for RevocationStore {}

impl RevocationStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Monotonic counter bumped on every effective store mutation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn bump_gen(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    /// Designates a single local root identity outside `pinned_roots` and
    /// `auto_pinned_roots`, preserving all user pin slots and pinned-tier capacity.
    pub fn set_local_root(&mut self, root_fp_hex: &str) -> Result<(), CoreError> {
        if !is_valid_fingerprint_hex(root_fp_hex) {
            return Err(CoreError::InvalidInput("invalid root fingerprint hex"));
        }
        if self.local_root.as_deref() != Some(root_fp_hex) {
            self.local_root = Some(root_fp_hex.to_string());
            self.auto_pinned_roots.retain(|r| r != root_fp_hex);
            self.known_roots.retain(|r| r != root_fp_hex);
            self.bump_gen();
        }
        Ok(())
    }

    pub fn is_pinned_or_local(&self, root_hex: &str) -> bool {
        self.pinned_roots.contains(root_hex) || self.local_root.as_deref() == Some(root_hex)
    }

    /// Returns true if a future revocation for `root_hex` is guaranteed a durable
    /// entry slot in this store (pinned, local, already holding an entry, or below
    /// `MAX_UNPINNED_ROOTS`).
    pub fn can_record_revocation(&self, root_hex: &str) -> bool {
        self.is_pinned_or_local(root_hex)
            || self.entries.contains_key(root_hex)
            || self.unpinned_entries_count() < MAX_UNPINNED_ROOTS
    }

    fn unpinned_entries_count(&self) -> usize {
        self.entries
            .keys()
            .filter(|k| !self.is_pinned_or_local(k))
            .count()
    }

    fn is_protected(&self, root_hex: &str, active_roots: &BTreeSet<String>) -> bool {
        self.is_pinned_or_local(root_hex)
            || self.auto_pinned_roots.iter().any(|r| r == root_hex)
            || active_roots.contains(root_hex)
    }

    fn total_tombstones(&self) -> usize {
        self.entries.values().map(|e| e.tombstones.len()).sum()
    }

    fn unpinned_tombstones(&self) -> usize {
        self.entries
            .iter()
            .filter(|(k, _)| !self.is_pinned_or_local(k))
            .map(|(_, e)| e.tombstones.len())
            .sum()
    }

    fn fits_tombstone_caps(
        &self,
        root_hex: &str,
        old_len: usize,
        new_len: usize,
        pure_floor_raise: bool,
    ) -> bool {
        // Compactions, floor raises, and equal-size replacements never fail capacity checks.
        if new_len <= old_len {
            return true;
        }
        let total_after = self.total_tombstones().saturating_sub(old_len).saturating_add(new_len);
        if total_after > MAX_TOTAL_TOMBSTONES {
            return false;
        }
        if !self.is_pinned_or_local(root_hex) {
            let unpinned_after = self
                .unpinned_tombstones()
                .saturating_sub(old_len)
                .saturating_add(new_len);
            if pure_floor_raise && new_len == old_len + 1 {
                // Allow a single pure floor-raise witness on a demoted root (> 16 tombstones)
                // or on an unpinned root at 16 tombstones within the unpinned budget.
                if old_len > MAX_UNPINNED_TOMBSTONES_PER_ROOT {
                    return true;
                }
                if old_len == MAX_UNPINNED_TOMBSTONES_PER_ROOT
                    && unpinned_after <= MAX_UNPINNED_TOTAL_TOMBSTONES
                {
                    return true;
                }
            }
            if new_len > MAX_UNPINNED_TOMBSTONES_PER_ROOT
                || unpinned_after > MAX_UNPINNED_TOTAL_TOMBSTONES
            {
                return false;
            }
        }
        true
    }

    /// Adds a root to the bounded evictable auto-pin ring (separate from user `pinned_roots`).
    /// Auto-pinned roots protect `known_roots` tracking placeholders only; they remain in the
    /// unpinned tombstone budget so untrusted evictions cannot consume pinned reserve.
    pub fn auto_pin_root(&mut self, root_fp_hex: &str) -> Result<(), CoreError> {
        if !is_valid_fingerprint_hex(root_fp_hex) {
            return Err(CoreError::InvalidInput("invalid root fingerprint hex"));
        }
        if self.is_pinned_or_local(root_fp_hex) {
            return Ok(());
        }
        if let Some(pos) = self.auto_pinned_roots.iter().position(|r| r == root_fp_hex) {
            if let Some(item) = self.auto_pinned_roots.remove(pos) {
                self.auto_pinned_roots.push_back(item);
            }
            return Ok(());
        }
        if self.auto_pinned_roots.len() >= MAX_AUTO_PINNED_ROOTS {
            self.auto_pinned_roots.pop_front();
        }
        self.auto_pinned_roots.push_back(root_fp_hex.to_string());
        self.bump_gen();
        Ok(())
    }

    /// Records a root observed in a verified identity while refusing to evict
    /// any protected root in `pinned_roots`, `auto_pinned_roots`, or `active_roots`.
    /// Returns `Ok(true)` if the root is tracked, `Ok(false)` if tracking is full.
    pub fn observe_root_protecting(
        &mut self,
        root_fp_hex: &str,
        active_roots: &BTreeSet<String>,
    ) -> Result<bool, CoreError> {
        if !is_valid_fingerprint_hex(root_fp_hex) {
            return Err(CoreError::InvalidInput("invalid root fingerprint hex"));
        }
        if self.is_pinned_or_local(root_fp_hex) {
            return Ok(true);
        }
        if self.entries.contains_key(root_fp_hex) {
            return Ok(true);
        }
        if let Some(pos) = self.known_roots.iter().position(|r| r == root_fp_hex) {
            if let Some(item) = self.known_roots.remove(pos) {
                self.known_roots.push_back(item);
            }
            return Ok(true);
        }
        if self.known_roots.len() >= MAX_UNPINNED_ROOTS {
            let Some(idx) = self
                .known_roots
                .iter()
                .position(|r| !self.is_protected(r, active_roots))
            else {
                return Ok(false);
            };
            self.known_roots.remove(idx);
        }
        self.known_roots.push_back(root_fp_hex.to_string());
        self.bump_gen();
        Ok(true)
    }

    /// Records a root observed in a verified identity/delegation so subsequent
    /// tombstones for it are accepted during automatic room/mailbox ingestion.
    pub fn observe_root(&mut self, root_fp_hex: &str) -> Result<(), CoreError> {
        if self.observe_root_protecting(root_fp_hex, &BTreeSet::new())? {
            Ok(())
        } else {
            Err(CoreError::PayloadTooLarge)
        }
    }

    /// Returns true if `root_fp_hex` is pinned, auto-pinned, active, holds stored
    /// revocation state, or was recently observed in a verified identity.
    pub fn is_tracked_root_with_active(
        &self,
        root_fp_hex: &str,
        active_roots: &BTreeSet<String>,
    ) -> bool {
        self.is_protected(root_fp_hex, active_roots)
            || self.entries.contains_key(root_fp_hex)
            || self.known_roots.iter().any(|r| r == root_fp_hex)
    }

    /// Returns true if `root_fp_hex` is pinned, auto-pinned, holds stored revocation state,
    /// or was recently observed in a verified identity.
    pub fn is_tracked_root(&self, root_fp_hex: &str) -> bool {
        self.is_tracked_root_with_active(root_fp_hex, &BTreeSet::new())
    }

    /// Pins a root fingerprint hex in the user pin budget so unpinned traffic can never evict it.
    pub fn pin_root(&mut self, root_fp_hex: &str) -> Result<(), CoreError> {
        if !is_valid_fingerprint_hex(root_fp_hex) {
            return Err(CoreError::InvalidInput("invalid root fingerprint hex"));
        }
        if !self.pinned_roots.contains(root_fp_hex) {
            if self.pinned_roots.len() >= MAX_PINNED_ROOTS {
                return Err(CoreError::PayloadTooLarge);
            }
            self.pinned_roots.insert(root_fp_hex.to_string());
            self.auto_pinned_roots.retain(|r| r != root_fp_hex);
            self.known_roots.retain(|r| r != root_fp_hex);
            self.bump_gen();
        }
        Ok(())
    }

    /// Removes a root fingerprint hex from the pinned set.
    pub fn unpin_root(&mut self, root_fp_hex: &str) {
        if self.pinned_roots.remove(root_fp_hex) {
            if !self.entries.contains_key(root_fp_hex) {
                let _ = self.observe_root(root_fp_hex);
            }
            self.bump_gen();
        }
    }

    pub fn is_pinned(&self, root_fp_hex: &str) -> bool {
        self.pinned_roots.contains(root_fp_hex)
    }

    pub fn pinned_roots(&self) -> Vec<String> {
        self.pinned_roots.iter().cloned().collect()
    }

    pub fn is_root_saturated(&self, root_fp_hex: &str) -> bool {
        self.entries
            .get(root_fp_hex)
            .is_some_and(RootRevocationState::is_saturated)
    }

    pub fn all_tombstones(&self) -> Vec<RevocationTombstone> {
        let mut out = Vec::new();
        for entry in self.entries.values() {
            out.extend(entry.tombstones.iter().cloned());
        }
        out
    }

    pub fn min_valid_serial(&self, root_fp_hex: &str) -> u64 {
        self.entries
            .get(root_fp_hex)
            .map(|e| e.min_valid_serial)
            .unwrap_or(1)
    }

    pub fn is_delegation_fields_revoked(
        &self,
        root_fp_hex: &str,
        device_fp_hex: &str,
        serial: u64,
    ) -> bool {
        self.entries
            .get(root_fp_hex)
            .is_some_and(|s| s.is_revoked(device_fp_hex, serial))
    }

    pub fn is_delegation_revoked(&self, info: &PeerDelegationInfo) -> bool {
        self.is_delegation_fields_revoked(&info.root.hex, &info.device.hex, info.serial)
    }

    pub fn is_cert_revoked(&self, cfg: &NamespaceConfig, cert: &DelegationCert) -> bool {
        let _ = cfg;
        let (Some(root_ed), Some(root_ml), Some(dev_ed), Some(dev_ml)) = (
            decode_b64url_exact::<ED25519_PUB_LEN>(&cert.root_ed_pub),
            decode_b64url_exact::<MLDSA65_PUB_LEN>(&cert.root_mldsa_pub),
            decode_b64url_exact::<ED25519_PUB_LEN>(&cert.device_ed_pub),
            decode_b64url_exact::<MLDSA65_PUB_LEN>(&cert.device_mldsa_pub),
        ) else {
            return true;
        };
        let root_fp = fingerprint(&root_ed, &root_ml);
        let dev_fp = fingerprint(&dev_ed, &dev_ml);
        self.is_delegation_fields_revoked(&root_fp.hex, &dev_fp.hex, cert.serial)
    }

    /// Verifies and monotonically merges a `RevocationTombstone`. Stored revocation
    /// entries are never evicted; tombstone-budget overflows saturate that root
    /// fail-closed with zero witness tombstones (preserving the pinned reserve),
    /// and a `1_025`th distinct unpinned root returns `PayloadTooLarge`.
    pub fn ingest(
        &mut self,
        cfg: &NamespaceConfig,
        tombstone: &RevocationTombstone,
    ) -> Result<bool, CoreError> {
        self.ingest_with_root(cfg, tombstone, false)
            .map(|o| o.is_some())
    }

    /// Verifies and merges a `RevocationTombstone` only when its root is already tracked
    /// (pinned, auto-pinned, previously observed, or already holding revocation state).
    pub fn ingest_tracked(
        &mut self,
        cfg: &NamespaceConfig,
        tombstone: &RevocationTombstone,
    ) -> Result<bool, CoreError> {
        self.ingest_with_root(cfg, tombstone, true)
            .map(|o| o.is_some())
    }

    /// Verifies and merges a `RevocationTombstone` once, returning `Ok(Some(root_fp))`
    /// iff effective revocation state strengthened.
    pub fn ingest_with_root(
        &mut self,
        cfg: &NamespaceConfig,
        tombstone: &RevocationTombstone,
        require_tracked: bool,
    ) -> Result<Option<Fingerprint>, CoreError> {
        self.ingest_with_root_protecting(cfg, tombstone, require_tracked, &BTreeSet::new())
    }

    /// Verifies and merges a `RevocationTombstone` while protecting `active_roots`
    /// (alongside `pinned_roots` and `auto_pinned_roots`) from eviction.
    pub fn ingest_with_root_protecting(
        &mut self,
        cfg: &NamespaceConfig,
        tombstone: &RevocationTombstone,
        require_tracked: bool,
        active_roots: &BTreeSet<String>,
    ) -> Result<Option<Fingerprint>, CoreError> {
        let root_fp = verify_revocation_tombstone(cfg, tombstone)
            .ok_or(CoreError::InvalidInput("invalid revocation tombstone"))?;
        let root_hex = root_fp.hex.clone();

        if require_tracked && !self.is_tracked_root_with_active(&root_hex, active_roots) {
            return Ok(None);
        }
        let existing = self.entries.get(&root_hex);
        if existing.is_none()
            && !self.is_pinned_or_local(&root_hex)
            && self.unpinned_entries_count() >= MAX_UNPINNED_ROOTS
        {
            return Err(CoreError::PayloadTooLarge);
        }
        let old_len = existing.map_or(0, |e| e.tombstones.len());
        let old_min = existing.map_or(1, |e| e.min_valid_serial);
        let mut next_state = existing.cloned().unwrap_or_else(RootRevocationState::new);
        if !next_state.apply_tombstone(tombstone) {
            return Ok(None);
        }
        let pure_floor_raise = tombstone.revoked_device_hex.is_none()
            && tombstone.revoked_serial.is_none()
            && next_state.min_valid_serial > old_min;
        if !self.fits_tombstone_caps(
            &root_hex,
            old_len,
            next_state.tombstones.len(),
            pure_floor_raise,
        ) {
            // Fail closed with zero witness tombstones rather than dropping a verified revocation.
            next_state.saturate_without_witnesses();
            if existing.is_some_and(|e| {
                e.device_saturated
                    && e.min_valid_serial >= next_state.min_valid_serial
                    && e.tombstones.is_empty()
            }) {
                return Ok(None);
            }
        }
        self.known_roots.retain(|r| r != &root_hex);
        self.entries.insert(root_hex, next_state);
        self.bump_gen();
        Ok(Some(root_fp))
    }

    /// Verifies and merges a `RevocationTombstone` while protecting `protected_roots`.
    pub fn ingest_protecting(
        &mut self,
        cfg: &NamespaceConfig,
        tombstone: &RevocationTombstone,
        protected_roots: &BTreeSet<String>,
    ) -> Result<bool, CoreError> {
        self.ingest_with_root_protecting(cfg, tombstone, false, protected_roots)
            .map(|o| o.is_some())
    }

    /// Merges an already-validated `RevocationStore` without re-verifying signatures,
    /// protecting `active_roots` when evicting empty `known_roots` placeholders.
    pub fn merge_from_protecting(
        &mut self,
        other: &RevocationStore,
        active_roots: &BTreeSet<String>,
    ) -> Result<(), CoreError> {
        let mut changed = false;
        if self.local_root.is_none() {
            if let Some(ref lr) = other.local_root {
                let _ = self.set_local_root(lr);
                changed = true;
            }
        }
        for r in &other.pinned_roots {
            if !self.pinned_roots.contains(r) {
                if self.pinned_roots.len() >= MAX_PINNED_ROOTS {
                    continue;
                }
                self.pinned_roots.insert(r.clone());
                self.auto_pinned_roots.retain(|k| k != r);
                self.known_roots.retain(|k| k != r);
                changed = true;
            }
        }
        for r in &other.auto_pinned_roots {
            let before = self.generation;
            let _ = self.auto_pin_root(r);
            if self.generation != before {
                changed = true;
            }
        }
        for r in &other.known_roots {
            let before = self.generation;
            let _ = self.observe_root_protecting(r, active_roots);
            if self.generation != before {
                changed = true;
            }
        }
        for (root_hex, src) in &other.entries {
            let existing = self.entries.get(root_hex);
            if existing == Some(src) {
                continue;
            }
            if existing.is_none()
                && !self.is_pinned_or_local(root_hex)
                && self.unpinned_entries_count() >= MAX_UNPINNED_ROOTS
            {
                continue;
            }
            let old_len = existing.map_or(0, |e| e.tombstones.len());
            let mut next_dst = existing.cloned().unwrap_or_else(RootRevocationState::new);
            // Replay witness tombstones first so apply_tombstone sees real transitions
            // and preserves witness tombstones before merging summary flags/floors.
            for t in &src.tombstones {
                let _ = next_dst.apply_tombstone(t);
            }
            let next_min = next_dst.min_valid_serial.max(src.min_valid_serial);
            if next_min > next_dst.min_valid_serial {
                next_dst.min_valid_serial = next_min;
                next_dst.revoked_serials.retain(|&s| s >= next_min);
                if next_dst.serial_saturated && next_min > next_dst.max_overflow_serial {
                    next_dst.serial_saturated = false;
                }
            }
            if src.device_saturated {
                next_dst.device_saturated = true;
            }
            if src.serial_saturated && next_dst.min_valid_serial <= src.max_overflow_serial {
                next_dst.serial_saturated = true;
                next_dst.max_overflow_serial =
                    next_dst.max_overflow_serial.max(src.max_overflow_serial);
            }
            for d in &src.revoked_devices {
                if !next_dst.revoked_devices.contains(d) {
                    if next_dst.revoked_devices.len() >= MAX_REVOKED_ITEMS_PER_ROOT {
                        next_dst.device_saturated = true;
                    } else {
                        next_dst.revoked_devices.insert(d.clone());
                    }
                }
            }
            for &s in &src.revoked_serials {
                if s >= next_dst.min_valid_serial && !next_dst.revoked_serials.contains(&s) {
                    if next_dst.revoked_serials.len() >= MAX_REVOKED_ITEMS_PER_ROOT {
                        next_dst.serial_saturated = true;
                        next_dst.max_overflow_serial = next_dst.max_overflow_serial.max(s);
                    } else {
                        next_dst.revoked_serials.insert(s);
                    }
                }
            }
            next_dst.compact_tombstones();
            if existing == Some(&next_dst) {
                continue;
            }
            let old_min = existing.map_or(1, |e| e.min_valid_serial);
            let old_devs = existing.map_or(0, |e| e.revoked_devices.len());
            let old_sers = existing.map_or(0, |e| e.revoked_serials.len());
            let pure_floor_raise = next_dst.min_valid_serial > old_min
                && next_dst.revoked_devices.len() == old_devs
                && next_dst.revoked_serials.len() == old_sers;
            if !self.fits_tombstone_caps(
                root_hex,
                old_len,
                next_dst.tombstones.len(),
                pure_floor_raise,
            ) {
                next_dst.saturate_without_witnesses();
                if existing == Some(&next_dst) {
                    continue;
                }
            }
            self.known_roots.retain(|r| r != root_hex);
            self.entries.insert(root_hex.clone(), next_dst);
            changed = true;
        }
        if changed {
            self.bump_gen();
        }
        Ok(())
    }

    /// Merges an already-validated `RevocationStore` without re-verifying signatures.
    pub fn merge_from(&mut self, other: &RevocationStore) -> Result<(), CoreError> {
        self.merge_from_protecting(other, &BTreeSet::new())
    }

    /// Serializes pinned roots, auto-pinned roots, known roots, saturation flags, and compacted tombstones.
    pub fn to_json(&self) -> Result<String, CoreError> {
        let mut tombstones = Vec::new();
        let mut saturated_roots = Vec::new();
        let mut serial_saturated_roots = Vec::new();
        for (root, entry) in &self.entries {
            if entry.device_saturated {
                saturated_roots.push(Value::String(root.clone()));
            } else if entry.serial_saturated {
                let mut sm = Map::new();
                sm.insert("root".into(), Value::String(root.clone()));
                sm.insert("max_serial".into(), Value::from(entry.max_overflow_serial));
                serial_saturated_roots.push(Value::Object(sm));
            }
            for t in &entry.tombstones {
                tombstones.push(t.to_value());
            }
        }
        let mut m = Map::new();
        m.insert("v".into(), Value::from(1u8));
        if let Some(ref lr) = self.local_root {
            m.insert("local_root".into(), Value::String(lr.clone()));
        }
        m.insert(
            "pinned_roots".into(),
            Value::Array(
                self.pinned_roots
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
        if !self.auto_pinned_roots.is_empty() {
            m.insert(
                "auto_pinned_roots".into(),
                Value::Array(
                    self.auto_pinned_roots
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            );
        }
        if !self.known_roots.is_empty() {
            m.insert(
                "known_roots".into(),
                Value::Array(
                    self.known_roots
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            );
        }
        if !saturated_roots.is_empty() {
            m.insert("saturated_roots".into(), Value::Array(saturated_roots));
        }
        if !serial_saturated_roots.is_empty() {
            m.insert(
                "serial_saturated_roots".into(),
                Value::Array(serial_saturated_roots),
            );
        }
        m.insert("tombstones".into(), Value::Array(tombstones));
        Ok(Value::Object(m).to_string())
    }

    /// Reconstructs a `RevocationStore` in order-independent passes, cryptographically
    /// re-verifying every tombstone once.
    pub fn from_json(cfg: &NamespaceConfig, json_str: &str) -> Result<Self, CoreError> {
        if json_str.len() > MAX_STORE_JSON_BYTES {
            return Err(CoreError::PayloadTooLarge);
        }
        if !check_json_depth(json_str.as_bytes(), DEFAULT_MAX_JSON_DEPTH) {
            return Err(CoreError::InvalidInput("revocation store json too deep"));
        }
        let val: Value = serde_json::from_str(json_str)
            .map_err(|_| CoreError::InvalidInput("invalid revocation store json"))?;
        let obj = val
            .as_object()
            .ok_or(CoreError::InvalidInput("invalid revocation store json"))?;
        if req_obj_u64(obj, "v") != Some(1) {
            return Err(CoreError::InvalidInput("unsupported revocation store version"));
        }
        let pinned_arr = obj
            .get("pinned_roots")
            .and_then(Value::as_array)
            .ok_or(CoreError::InvalidInput("invalid revocation store json"))?;
        let tomb_arr = obj
            .get("tombstones")
            .and_then(Value::as_array)
            .ok_or(CoreError::InvalidInput("invalid revocation store json"))?;
        if tomb_arr.len() > MAX_TOTAL_TOMBSTONES {
            return Err(CoreError::PayloadTooLarge);
        }
        let mut store = Self::new();
        if let Some(lr_val) = obj.get("local_root") {
            if !lr_val.is_null() {
                let lr = lr_val
                    .as_str()
                    .ok_or(CoreError::InvalidInput("invalid local_root"))?;
                store.set_local_root(lr)?;
            }
        }
        for rv in pinned_arr {
            let root = rv
                .as_str()
                .ok_or(CoreError::InvalidInput("invalid root fingerprint hex"))?;
            store.pin_root(root)?;
        }
        if let Some(auto_val) = obj.get("auto_pinned_roots") {
            let auto_arr = auto_val
                .as_array()
                .ok_or(CoreError::InvalidInput("invalid auto_pinned_roots"))?;
            for av in auto_arr {
                let root = av
                    .as_str()
                    .ok_or(CoreError::InvalidInput("invalid root fingerprint hex"))?;
                store.auto_pin_root(root)?;
            }
        }
        if let Some(known_val) = obj.get("known_roots") {
            let known_arr = known_val
                .as_array()
                .ok_or(CoreError::InvalidInput("invalid known_roots"))?;
            for kv in known_arr {
                let root = kv
                    .as_str()
                    .ok_or(CoreError::InvalidInput("invalid root fingerprint hex"))?;
                let _ = store.observe_root_protecting(root, &BTreeSet::new())?;
            }
        }
        let mut saturated_set = BTreeSet::new();
        if let Some(sat_val) = obj.get("saturated_roots") {
            let sat_arr = sat_val
                .as_array()
                .ok_or(CoreError::InvalidInput("invalid saturated_roots"))?;
            for sv in sat_arr {
                let root = sv
                    .as_str()
                    .ok_or(CoreError::InvalidInput("invalid root fingerprint hex"))?;
                if !is_valid_fingerprint_hex(root) {
                    return Err(CoreError::InvalidInput("invalid root fingerprint hex"));
                }
                saturated_set.insert(root.to_string());
            }
        }
        let mut serial_saturated_map: BTreeMap<String, u64> = BTreeMap::new();
        if let Some(ss_val) = obj.get("serial_saturated_roots") {
            let ss_arr = ss_val
                .as_array()
                .ok_or(CoreError::InvalidInput("invalid serial_saturated_roots"))?;
            for sv in ss_arr {
                let so = sv
                    .as_object()
                    .ok_or(CoreError::InvalidInput("invalid serial_saturated_roots entry"))?;
                let root = so
                    .get("root")
                    .and_then(Value::as_str)
                    .filter(|s| is_valid_fingerprint_hex(s))
                    .ok_or(CoreError::InvalidInput("invalid root fingerprint hex"))?;
                let max_s = req_obj_u64(so, "max_serial")
                    .filter(|&v| v <= MAX_SAFE_JSON_UINT)
                    .ok_or(CoreError::InvalidInput("invalid max_serial"))?;
                serial_saturated_map.insert(root.to_string(), max_s);
            }
        }
        if saturated_set.len().saturating_add(serial_saturated_map.len()) > MAX_TOTAL_TOMBSTONES {
            return Err(CoreError::PayloadTooLarge);
        }
        // Pass 1: verify every tombstone once and group by root.
        let mut grouped: BTreeMap<String, Vec<RevocationTombstone>> = BTreeMap::new();
        for tv in tomb_arr {
            let tombstone = RevocationTombstone::from_value(tv)
                .ok_or(CoreError::InvalidInput("invalid revocation tombstone"))?;
            let root_fp = verify_revocation_tombstone(cfg, &tombstone)
                .ok_or(CoreError::InvalidInput("invalid revocation tombstone"))?;
            grouped.entry(root_fp.hex).or_default().push(tombstone);
        }
        // Pass 2: compute max floor per root first so replay is strictly order-independent.
        // Reloaded tombstones and zero-witness saturation entries are each capped at
        // MAX_TOTAL_TOMBSTONES (2_048), so pin/unpin and local_root rotations remain reloadable.
        for (root_hex, tombs) in grouped {
            let max_floor = tombs
                .iter()
                .map(|t| t.min_valid_serial)
                .max()
                .unwrap_or(1);
            let mut state = RootRevocationState::new();
            state.min_valid_serial = max_floor;
            if saturated_set.contains(&root_hex) {
                state.device_saturated = true;
            }
            if let Some(&ms) = serial_saturated_map.get(&root_hex) {
                if max_floor <= ms {
                    state.serial_saturated = true;
                    state.max_overflow_serial = ms;
                }
            }
            for t in &tombs {
                if let Some(ref d) = t.revoked_device_hex {
                    if state.revoked_devices.len() >= MAX_REVOKED_ITEMS_PER_ROOT
                        && !state.revoked_devices.contains(d)
                    {
                        state.device_saturated = true;
                    } else {
                        state.revoked_devices.insert(d.clone());
                    }
                }
                if let Some(s) = t.revoked_serial {
                    if s >= max_floor {
                        if state.revoked_serials.len() >= MAX_REVOKED_ITEMS_PER_ROOT
                            && !state.revoked_serials.contains(&s)
                        {
                            state.serial_saturated = true;
                            state.max_overflow_serial = state.max_overflow_serial.max(s);
                        } else {
                            state.revoked_serials.insert(s);
                        }
                    }
                }
            }
            state.tombstones = tombs;
            state.compact_tombstones();
            if store.total_tombstones().saturating_add(state.tombstones.len())
                > MAX_TOTAL_TOMBSTONES
            {
                return Err(CoreError::PayloadTooLarge);
            }
            store.known_roots.retain(|r| r != &root_hex);
            store.entries.insert(root_hex, state);
        }
        // Preserve saturation flags even if a saturated root had zero witness tombstones.
        for root_hex in saturated_set {
            if !store.entries.contains_key(&root_hex) {
                let mut state = RootRevocationState::new();
                state.device_saturated = true;
                store.known_roots.retain(|r| r != &root_hex);
                store.entries.insert(root_hex, state);
            }
        }
        for (root_hex, max_s) in serial_saturated_map {
            if !store.entries.contains_key(&root_hex) {
                let mut state = RootRevocationState::new();
                state.serial_saturated = true;
                state.max_overflow_serial = max_s;
                store.known_roots.retain(|r| r != &root_hex);
                store.entries.insert(root_hex, state);
            }
        }
        store.bump_gen();
        Ok(store)
    }
}
