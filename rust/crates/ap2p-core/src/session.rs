use core::fmt;
use std::collections::{BTreeMap, VecDeque};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::NamespaceConfig;
use crate::delegation::{PeerDelegationInfo, RevocationStore};
use crate::derivations::{hkdf_sha256, hkdf_sha256_32};
use crate::error::CoreError;
use crate::identity::{fingerprint, verify_bundle_identity_at, BundleIdentity, Fingerprint};
use crate::json_guard::{check_json_depth, DEFAULT_MAX_JSON_DEPTH};
use crate::padding::{pad, unpad};
use crate::pq::{
    mlkem1024_decaps, mlkem1024_encaps, mlkem1024_encaps_from_seed, mlkem1024_public, x25519_dh,
    x25519_public, xwing_decaps, xwing_encaps, xwing_encaps_from_seed, xwing_public, EntropySource,
    ED25519_PUB_LEN, MLDSA65_PUB_LEN, MLKEM1024_CT_LEN, MLKEM1024_PUB_LEN, MLKEM1024_SEED_LEN,
    X25519_LEN, XWING_CT_LEN, XWING_PUB_LEN, XWING_SEED_LEN,
};
use crate::sealed_state::{
    export_sealed, export_sealed_with_entropy, import_sealed, SealedStateGuard,
};
use crate::transcript::{transcript_hash, transcript_hash_512};

pub const PREFIX_SESSION: u8 = 0x03;
pub const SUB_START: u8 = 0x01;
pub const SUB_ONGOING: u8 = 0x02;

pub const SESSION_MAX_GAP: u32 = 10_000;
pub const SESSION_START_MAX_GAP: u32 = 256;
pub const SESSION_MAX_SKIP_KEPT: usize = 512;
pub const SESSION_MAX_SKIP_RECENT: usize = 256;
pub const SESSION_MAX_SEEN: usize = 256;
pub const SESSION_MAX_HEADER_BYTES: usize = 32_768;
const SESSION_MAX_ONGOING_HEADER_BYTES: usize = 16_384;
const MAX_PREV_HEADER_KEYS: usize = 8;

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC key");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut res = Zeroizing::new([0u8; 32]);
    res.copy_from_slice(&out);
    res
}

fn chacha_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    cipher
        .encrypt(Nonce::from_slice(nonce), Payload { msg: plain, aad })
        .expect("ChaCha20-Poly1305 encrypt cannot fail")
}

fn chacha_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    if ct.len() < 16 {
        return None;
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key).ok()?;
    let pt = cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .ok()?;
    Some(Zeroizing::new(pt))
}

fn b64_enc(b: &[u8]) -> String {
    STANDARD.encode(b)
}

fn b64url_enc(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn decode_url_exact<const N: usize>(s: &str) -> Option<[u8; N]> {
    URL_SAFE_NO_PAD.decode(s).ok()?.try_into().ok()
}

fn decode_std_exact<const N: usize>(s: &str) -> Option<[u8; N]> {
    STANDARD.decode(s).ok()?.try_into().ok()
}

/// Private key bundle for 1:1 PQ `Sessions`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PrivateBundle {
    pub kx: [u8; X25519_LEN],
    pub xw: [u8; XWING_SEED_LEN],
    pub mk: [u8; MLKEM1024_SEED_LEN],
}

impl fmt::Debug for PrivateBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateBundle")
            .field("kx", &"<redacted>")
            .field("xw", &"<redacted>")
            .field("mk", &"<redacted>")
            .finish()
    }
}

impl PrivateBundle {
    pub fn generate(rng: &mut dyn EntropySource) -> Self {
        let mut kx = [0u8; X25519_LEN];
        let mut xw = [0u8; XWING_SEED_LEN];
        let mut mk = [0u8; MLKEM1024_SEED_LEN];
        rng.fill_bytes(&mut kx);
        rng.fill_bytes(&mut xw);
        rng.fill_bytes(&mut mk);
        Self { kx, xw, mk }
    }

    pub fn from_seeds(
        kx: [u8; X25519_LEN],
        xw: [u8; XWING_SEED_LEN],
        mk: [u8; MLKEM1024_SEED_LEN],
    ) -> Self {
        Self { kx, xw, mk }
    }

    pub fn public_bundle(&self, id: Option<BundleIdentity>) -> PublicBundle {
        PublicBundle {
            kx: b64url_enc(&x25519_public(&self.kx)),
            xw: b64url_enc(&xwing_public(&self.xw)),
            mk: b64url_enc(&mlkem1024_public(&self.mk)),
            id,
        }
    }
}

/// Public key bundle exchanged out of band or over a verified room channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicBundle {
    pub kx: String,
    pub xw: String,
    pub mk: String,
    pub id: Option<BundleIdentity>,
}

impl Serialize for PublicBundle {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = 3 + usize::from(self.id.is_some());
        let mut s = serializer.serialize_struct("PublicBundle", len)?;
        s.serialize_field("kx", &self.kx)?;
        s.serialize_field("xw", &self.xw)?;
        s.serialize_field("mk", &self.mk)?;
        if let Some(ref id) = self.id {
            s.serialize_field("id", id)?;
        }
        s.end()
    }
}

impl<'de> Deserialize<'de> for PublicBundle {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        let o = v
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("expected object"))?;
        let req_str = |k: &str| {
            o.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| serde::de::Error::custom("missing string field"))
        };
        let id = match o.get("id") {
            None | Some(Value::Null) => None,
            Some(iv) => Some(
                BundleIdentity::deserialize(iv)
                    .map_err(|_| serde::de::Error::custom("invalid id"))?,
            ),
        };
        Ok(Self {
            kx: req_str("kx")?,
            xw: req_str("xw")?,
            mk: req_str("mk")?,
            id,
        })
    }
}

#[derive(Clone)]
pub struct ValidatedBundle {
    kx: [u8; X25519_LEN],
    xw: [u8; XWING_PUB_LEN],
    mk: [u8; MLKEM1024_PUB_LEN],
    ed_pub: Vec<u8>,
    mldsa_pub: Vec<u8>,
    root_ed_pub: Vec<u8>,
    root_mldsa_pub: Vec<u8>,
    cert_hash: Option<[u8; 32]>,
    delegation: Option<PeerDelegationInfo>,
}

/// Precomputed responder context (`validated public bundle + K_pre`) allowing
/// Stage-1 DoS pre-filtering in ~50 ns with zero public-key operations on junk frames.
pub struct ResponderContext {
    cfg: NamespaceConfig,
    my_kx: Zeroizing<[u8; X25519_LEN]>,
    my_xw: Zeroizing<[u8; XWING_SEED_LEN]>,
    my_mk: Zeroizing<[u8; MLKEM1024_SEED_LEN]>,
    my_val: ValidatedBundle,
    k_pre: Zeroizing<[u8; 32]>,
    context: String,
}

impl ResponderContext {
    pub fn new(
        cfg: &NamespaceConfig,
        me: &PrivateBundle,
        my_id: Option<BundleIdentity>,
        context: impl Into<String>,
    ) -> Option<Self> {
        Self::new_at(cfg, me, my_id, context, None, None)
    }

    pub fn new_at(
        cfg: &NamespaceConfig,
        me: &PrivateBundle,
        my_id: Option<BundleIdentity>,
        context: impl Into<String>,
        now_unix_s: Option<u64>,
        revocations: Option<&RevocationStore>,
    ) -> Option<Self> {
        let context = context.into();
        let my_pub = me.public_bundle(my_id);
        let my_val = my_pub.validate_at(cfg, now_unix_s, revocations)?;
        let k_pre = pretag_key(cfg, &my_val.kx, &my_val.xw, &my_val.mk, &context);
        Some(Self {
            cfg: cfg.clone(),
            my_kx: Zeroizing::new(me.kx),
            my_xw: Zeroizing::new(me.xw),
            my_mk: Zeroizing::new(me.mk),
            my_val,
            k_pre,
            context,
        })
    }
}

impl PublicBundle {
    fn validate(&self, cfg: &NamespaceConfig) -> Option<ValidatedBundle> {
        self.validate_at(cfg, None, None)
    }

    fn validate_at(
        &self,
        cfg: &NamespaceConfig,
        now_unix_s: Option<u64>,
        revocations: Option<&RevocationStore>,
    ) -> Option<ValidatedBundle> {
        let kx: [u8; X25519_LEN] = decode_url_exact(&self.kx)?;
        let xw: [u8; XWING_PUB_LEN] = decode_url_exact(&self.xw)?;
        let mk: [u8; MLKEM1024_PUB_LEN] = decode_url_exact(&self.mk)?;
        let (ed_pub, mldsa_pub, root_ed_pub, root_mldsa_pub, cert_hash, delegation) =
            match &self.id {
                Some(bid) => {
                    let (e, m, del_meta) =
                        verify_bundle_identity_at(cfg, &kx, &xw, &mk, bid, now_unix_s, revocations)?;
                    match del_meta {
                        Some((re, rm, ch, info)) => (
                            e.to_vec(),
                            m.to_vec(),
                            re.to_vec(),
                            rm.to_vec(),
                            Some(ch),
                            Some(info),
                        ),
                        None => (e.to_vec(), m.to_vec(), Vec::new(), Vec::new(), None, None),
                    }
                }
                None => (
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                    None,
                ),
            };
        Some(ValidatedBundle {
            kx,
            xw,
            mk,
            ed_pub,
            mldsa_pub,
            root_ed_pub,
            root_mldsa_pub,
            cert_hash,
            delegation,
        })
    }

    /// Encodes the bundle as URL-safe base64 JSON.
    pub fn to_b64url(&self) -> String {
        let json = serde_json::to_vec(self).expect("bundle serialization cannot fail");
        b64url_enc(&json)
    }

    /// Parses a bundle from URL-safe base64 JSON with depth checking.
    pub fn from_b64url(s: &str) -> Option<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(s).ok()?;
        if !check_json_depth(&bytes, DEFAULT_MAX_JSON_DEPTH) {
            return None;
        }
        serde_json::from_slice(&bytes).ok()
    }
}

fn de_req_str<E: serde::de::Error>(o: &serde_json::Map<String, Value>, k: &str) -> Result<String, E> {
    o.get(k)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| E::custom("missing string field"))
}

fn de_opt_str<E: serde::de::Error>(o: &serde_json::Map<String, Value>, k: &str) -> Result<Option<String>, E> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(E::custom("expected string")),
    }
}

fn de_req_u32<E: serde::de::Error>(o: &serde_json::Map<String, Value>, k: &str) -> Result<u32, E> {
    let n = o
        .get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| E::custom("missing integer field"))?;
    u32::try_from(n).map_err(|_| E::custom("integer overflow"))
}

fn de_req_u8<E: serde::de::Error>(o: &serde_json::Map<String, Value>, k: &str) -> Result<u8, E> {
    let n = o
        .get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| E::custom("missing integer field"))?;
    u8::try_from(n).map_err(|_| E::custom("integer overflow"))
}

fn de_bytes_vec<E: serde::de::Error>(v: &Value) -> Result<Vec<u8>, E> {
    let arr = v.as_array().ok_or_else(|| E::custom("expected byte array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let b = item.as_u64().ok_or_else(|| E::custom("expected byte"))?;
        out.push(u8::try_from(b).map_err(|_| E::custom("byte overflow"))?);
    }
    Ok(out)
}

fn de_bytes_arr<const N: usize, E: serde::de::Error>(v: &Value) -> Result<[u8; N], E> {
    let vec = de_bytes_vec::<E>(v)?;
    vec.try_into()
        .map_err(|_| E::custom("unexpected byte array length"))
}

fn de_opt_bytes_arr<const N: usize, E: serde::de::Error>(
    o: &serde_json::Map<String, Value>,
    k: &str,
) -> Result<Option<[u8; N]>, E> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => Ok(Some(de_bytes_arr::<N, E>(v)?)),
    }
}

fn de_opt_bytes_vec<E: serde::de::Error>(
    o: &serde_json::Map<String, Value>,
    k: &str,
) -> Result<Option<Vec<u8>>, E> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => Ok(Some(de_bytes_vec::<E>(v)?)),
    }
}

#[derive(Clone)]
struct StartHeader {
    v: u8,
    kx_a: String,
    xw_a: String,
    mk_a: String,
    id_a: Option<BundleIdentity>,
    ct_xw: String,
    ct_mk: String,
    dh: String,
    kp: String,
    pn: u32,
    n: u32,
}

impl Serialize for StartHeader {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = 10 + usize::from(self.id_a.is_some());
        let mut s = serializer.serialize_struct("StartHeader", len)?;
        s.serialize_field("v", &self.v)?;
        s.serialize_field("kx_a", &self.kx_a)?;
        s.serialize_field("xw_a", &self.xw_a)?;
        s.serialize_field("mk_a", &self.mk_a)?;
        if let Some(ref id_a) = self.id_a {
            s.serialize_field("id_a", id_a)?;
        }
        s.serialize_field("ct_xw", &self.ct_xw)?;
        s.serialize_field("ct_mk", &self.ct_mk)?;
        s.serialize_field("dh", &self.dh)?;
        s.serialize_field("kp", &self.kp)?;
        s.serialize_field("pn", &self.pn)?;
        s.serialize_field("n", &self.n)?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for StartHeader {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        let o = v
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("expected object"))?;
        let id_a = match o.get("id_a") {
            None | Some(Value::Null) => None,
            Some(iv) => Some(
                BundleIdentity::deserialize(iv)
                    .map_err(|_| serde::de::Error::custom("invalid id_a"))?,
            ),
        };
        Ok(Self {
            v: de_req_u8(o, "v")?,
            kx_a: de_req_str(o, "kx_a")?,
            xw_a: de_req_str(o, "xw_a")?,
            mk_a: de_req_str(o, "mk_a")?,
            id_a,
            ct_xw: de_req_str(o, "ct_xw")?,
            ct_mk: de_req_str(o, "ct_mk")?,
            dh: de_req_str(o, "dh")?,
            kp: de_req_str(o, "kp")?,
            pn: de_req_u32(o, "pn")?,
            n: de_req_u32(o, "n")?,
        })
    }
}

#[derive(Clone)]
struct OngoingHeader {
    v: u8,
    dh: String,
    kp: String,
    pn: u32,
    n: u32,
    kc: Option<String>,
    ac: Option<String>,
}

impl Serialize for OngoingHeader {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = 5 + usize::from(self.kc.is_some()) + usize::from(self.ac.is_some());
        let mut s = serializer.serialize_struct("OngoingHeader", len)?;
        s.serialize_field("v", &self.v)?;
        s.serialize_field("dh", &self.dh)?;
        s.serialize_field("kp", &self.kp)?;
        s.serialize_field("pn", &self.pn)?;
        s.serialize_field("n", &self.n)?;
        if let Some(ref kc) = self.kc {
            s.serialize_field("kc", kc)?;
        }
        if let Some(ref ac) = self.ac {
            s.serialize_field("ac", ac)?;
        }
        s.end()
    }
}

impl<'de> Deserialize<'de> for OngoingHeader {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        let o = v
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("expected object"))?;
        Ok(Self {
            v: de_req_u8(o, "v")?,
            dh: de_req_str(o, "dh")?,
            kp: de_req_str(o, "kp")?,
            pn: de_req_u32(o, "pn")?,
            n: de_req_u32(o, "n")?,
            kc: de_opt_str(o, "kc")?,
            ac: de_opt_str(o, "ac")?,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Initiator,
    Responder,
}

impl Serialize for Role {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match self {
            Self::Initiator => "Initiator",
            Self::Responder => "Responder",
        })
    }
}

impl<'de> Deserialize<'de> for Role {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "Initiator" => Ok(Self::Initiator),
            "Responder" => Ok(Self::Responder),
            _ => Err(serde::de::Error::custom("invalid role")),
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct HeaderKeyPair {
    enc: [u8; 32],
    tag: [u8; 32],
}

impl Serialize for HeaderKeyPair {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("HeaderKeyPair", 2)?;
        s.serialize_field("enc", &self.enc.as_slice())?;
        s.serialize_field("tag", &self.tag.as_slice())?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for HeaderKeyPair {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        let o = v
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("expected object"))?;
        Ok(Self {
            enc: de_bytes_arr::<32, D::Error>(
                o.get("enc")
                    .ok_or_else(|| serde::de::Error::custom("missing enc"))?,
            )?,
            tag: de_bytes_arr::<32, D::Error>(
                o.get("tag")
                    .ok_or_else(|| serde::de::Error::custom("missing tag"))?,
            )?,
        })
    }
}

#[derive(Clone)]
struct StartMaterial {
    salt_pre_unused: bool,
    ek_pub: [u8; X25519_LEN],
    ek_dh_shared: [u8; 32],
    header: StartHeader,
}

impl Serialize for StartMaterial {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("StartMaterial", 4)?;
        s.serialize_field("salt_pre_unused", &self.salt_pre_unused)?;
        s.serialize_field("ek_pub", &self.ek_pub.as_slice())?;
        s.serialize_field("ek_dh_shared", &self.ek_dh_shared.as_slice())?;
        s.serialize_field("header", &self.header)?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for StartMaterial {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        let o = v
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("expected object"))?;
        let salt_pre_unused = o
            .get("salt_pre_unused")
            .and_then(Value::as_bool)
            .ok_or_else(|| serde::de::Error::custom("missing salt_pre_unused"))?;
        let ek_pub = de_bytes_arr::<X25519_LEN, D::Error>(
            o.get("ek_pub")
                .ok_or_else(|| serde::de::Error::custom("missing ek_pub"))?,
        )?;
        let ek_dh_shared = de_bytes_arr::<32, D::Error>(
            o.get("ek_dh_shared")
                .ok_or_else(|| serde::de::Error::custom("missing ek_dh_shared"))?,
        )?;
        let header = StartHeader::deserialize(
            o.get("header")
                .ok_or_else(|| serde::de::Error::custom("missing header"))?,
        )
        .map_err(|_| serde::de::Error::custom("invalid header"))?;
        Ok(Self {
            salt_pre_unused,
            ek_pub,
            ek_dh_shared,
            header,
        })
    }
}

impl Zeroize for StartMaterial {
    fn zeroize(&mut self) {
        self.ek_dh_shared.zeroize();
    }
}

#[derive(Clone)]
struct PersistedSessionState {
    namespace: String,
    storage_prefix: String,
    role: Role,
    hash: [u8; 32],
    root: [u8; 32],
    dh_seed: [u8; 32],
    dh_pub: [u8; 32],
    their_dh: Option<[u8; 32]>,
    kem_seed: Option<[u8; 32]>,
    kem_pub: Option<Vec<u8>>,
    static_kem_seed: Option<[u8; 32]>,
    their_static_kem: Option<Vec<u8>>,
    kem_ct: Option<Vec<u8>>,
    auth_ct: Option<Vec<u8>>,
    send_chain: Option<[u8; 32]>,
    recv_chain: Option<[u8; 32]>,
    send_hdr_key: Option<HeaderKeyPair>,
    recv_hdr_key: Option<HeaderKeyPair>,
    prev_recv_hdr_keys: Vec<HeaderKeyPair>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: Vec<(Vec<u8>, u32, Vec<u8>)>,
    seen: Vec<[u8; 16]>,
    start: Option<StartMaterial>,
    /// Stored as `(ek_pub, DH(kx_B, ek_pub), k_pre)` — never long-term `kx_B`.
    responder_start_guard: Option<([u8; 32], [u8; 32], [u8; 32])>,
    retired_their_dhs: Vec<[u8; 32]>,
    peer_identity: Option<Fingerprint>,
    peer_delegation: Option<PeerDelegationInfo>,
    self_delegation: Option<PeerDelegationInfo>,
    bundle_a_hash: [u8; 32],
    bundle_b_hash: [u8; 32],
}

impl Serialize for PersistedSessionState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = 30
            + usize::from(self.peer_delegation.is_some())
            + usize::from(self.self_delegation.is_some());
        let mut s = serializer.serialize_struct("PersistedSessionState", len)?;
        s.serialize_field("namespace", &self.namespace)?;
        s.serialize_field("storage_prefix", &self.storage_prefix)?;
        s.serialize_field("role", &self.role)?;
        s.serialize_field("hash", &self.hash.as_slice())?;
        s.serialize_field("root", &self.root.as_slice())?;
        s.serialize_field("dh_seed", &self.dh_seed.as_slice())?;
        s.serialize_field("dh_pub", &self.dh_pub.as_slice())?;
        s.serialize_field("their_dh", &self.their_dh.as_ref().map(|a| a.as_slice()))?;
        s.serialize_field("kem_seed", &self.kem_seed.as_ref().map(|a| a.as_slice()))?;
        s.serialize_field("kem_pub", &self.kem_pub)?;
        s.serialize_field(
            "static_kem_seed",
            &self.static_kem_seed.as_ref().map(|a| a.as_slice()),
        )?;
        s.serialize_field("their_static_kem", &self.their_static_kem)?;
        s.serialize_field("kem_ct", &self.kem_ct)?;
        s.serialize_field("auth_ct", &self.auth_ct)?;
        s.serialize_field(
            "send_chain",
            &self.send_chain.as_ref().map(|a| a.as_slice()),
        )?;
        s.serialize_field(
            "recv_chain",
            &self.recv_chain.as_ref().map(|a| a.as_slice()),
        )?;
        s.serialize_field("send_hdr_key", &self.send_hdr_key)?;
        s.serialize_field("recv_hdr_key", &self.recv_hdr_key)?;
        s.serialize_field("prev_recv_hdr_keys", &self.prev_recv_hdr_keys)?;
        s.serialize_field("ns", &self.ns)?;
        s.serialize_field("nr", &self.nr)?;
        s.serialize_field("pn", &self.pn)?;
        s.serialize_field("skipped", &self.skipped)?;
        let seen_slices: Vec<&[u8]> = self.seen.iter().map(|a| a.as_slice()).collect();
        s.serialize_field("seen", &seen_slices)?;
        s.serialize_field("start", &self.start)?;
        let guard_opt = self
            .responder_start_guard
            .as_ref()
            .map(|(a, b, c)| (a.as_slice(), b.as_slice(), c.as_slice()));
        s.serialize_field("responder_start_guard", &guard_opt)?;
        let ret_slices: Vec<&[u8]> = self
            .retired_their_dhs
            .iter()
            .map(|a| a.as_slice())
            .collect();
        s.serialize_field("retired_their_dhs", &ret_slices)?;
        s.serialize_field("peer_identity", &self.peer_identity)?;
        if let Some(ref pd) = self.peer_delegation {
            s.serialize_field("peer_delegation", pd)?;
        }
        if let Some(ref sd) = self.self_delegation {
            s.serialize_field("self_delegation", sd)?;
        }
        s.serialize_field("bundle_a_hash", &self.bundle_a_hash.as_slice())?;
        s.serialize_field("bundle_b_hash", &self.bundle_b_hash.as_slice())?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for PersistedSessionState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        let o = v
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("expected object"))?;
        let role = Role::deserialize(
            o.get("role")
                .ok_or_else(|| serde::de::Error::custom("missing role"))?,
        )
        .map_err(|_| serde::de::Error::custom("invalid role"))?;
        let send_hdr_key = match o.get("send_hdr_key") {
            None | Some(Value::Null) => None,
            Some(hv) => Some(
                HeaderKeyPair::deserialize(hv)
                    .map_err(|_| serde::de::Error::custom("invalid send_hdr_key"))?,
            ),
        };
        let recv_hdr_key = match o.get("recv_hdr_key") {
            None | Some(Value::Null) => None,
            Some(hv) => Some(
                HeaderKeyPair::deserialize(hv)
                    .map_err(|_| serde::de::Error::custom("invalid recv_hdr_key"))?,
            ),
        };
        let prev_arr = o
            .get("prev_recv_hdr_keys")
            .and_then(Value::as_array)
            .ok_or_else(|| serde::de::Error::custom("missing prev_recv_hdr_keys"))?;
        let mut prev_recv_hdr_keys = Vec::with_capacity(prev_arr.len());
        for item in prev_arr {
            prev_recv_hdr_keys.push(
                HeaderKeyPair::deserialize(item)
                    .map_err(|_| serde::de::Error::custom("invalid header key"))?,
            );
        }
        let skipped_arr = o
            .get("skipped")
            .and_then(Value::as_array)
            .ok_or_else(|| serde::de::Error::custom("missing skipped"))?;
        let mut skipped = Vec::with_capacity(skipped_arr.len());
        for item in skipped_arr {
            let tup = item
                .as_array()
                .ok_or_else(|| serde::de::Error::custom("invalid skipped tuple"))?;
            if tup.len() != 3 {
                return Err(serde::de::Error::custom("invalid skipped tuple len"));
            }
            let dh = de_bytes_vec::<D::Error>(&tup[0])?;
            let n = u32::try_from(
                tup[1]
                    .as_u64()
                    .ok_or_else(|| serde::de::Error::custom("invalid skipped n"))?,
            )
            .map_err(|_| serde::de::Error::custom("invalid skipped n"))?;
            let kn = de_bytes_vec::<D::Error>(&tup[2])?;
            skipped.push((dh, n, kn));
        }
        let seen_arr = o
            .get("seen")
            .and_then(Value::as_array)
            .ok_or_else(|| serde::de::Error::custom("missing seen"))?;
        let mut seen = Vec::with_capacity(seen_arr.len());
        for item in seen_arr {
            seen.push(de_bytes_arr::<16, D::Error>(item)?);
        }
        let start = match o.get("start") {
            None | Some(Value::Null) => None,
            Some(sv) => Some(
                StartMaterial::deserialize(sv)
                    .map_err(|_| serde::de::Error::custom("invalid start"))?,
            ),
        };
        let responder_start_guard = match o.get("responder_start_guard") {
            None | Some(Value::Null) => None,
            Some(gv) => {
                let tup = gv
                    .as_array()
                    .ok_or_else(|| serde::de::Error::custom("invalid guard"))?;
                if tup.len() != 3 {
                    return Err(serde::de::Error::custom("invalid guard len"));
                }
                Some((
                    de_bytes_arr::<32, D::Error>(&tup[0])?,
                    de_bytes_arr::<32, D::Error>(&tup[1])?,
                    de_bytes_arr::<32, D::Error>(&tup[2])?,
                ))
            }
        };
        let ret_arr = o
            .get("retired_their_dhs")
            .and_then(Value::as_array)
            .ok_or_else(|| serde::de::Error::custom("missing retired_their_dhs"))?;
        let mut retired_their_dhs = Vec::with_capacity(ret_arr.len());
        for item in ret_arr {
            retired_their_dhs.push(de_bytes_arr::<32, D::Error>(item)?);
        }
        let peer_identity = match o.get("peer_identity") {
            None | Some(Value::Null) => None,
            Some(pv) => Some(
                Fingerprint::deserialize(pv)
                    .map_err(|_| serde::de::Error::custom("invalid peer_identity"))?,
            ),
        };
        let peer_delegation = match o.get("peer_delegation") {
            None | Some(Value::Null) => None,
            Some(dv) => Some(
                PeerDelegationInfo::from_value(dv)
                    .ok_or_else(|| serde::de::Error::custom("invalid peer_delegation"))?,
            ),
        };
        let self_delegation = match o.get("self_delegation") {
            None | Some(Value::Null) => None,
            Some(dv) => Some(
                PeerDelegationInfo::from_value(dv)
                    .ok_or_else(|| serde::de::Error::custom("invalid self_delegation"))?,
            ),
        };
        Ok(Self {
            namespace: de_req_str(o, "namespace")?,
            storage_prefix: de_req_str(o, "storage_prefix")?,
            role,
            hash: de_bytes_arr::<32, D::Error>(
                o.get("hash")
                    .ok_or_else(|| serde::de::Error::custom("missing hash"))?,
            )?,
            root: de_bytes_arr::<32, D::Error>(
                o.get("root")
                    .ok_or_else(|| serde::de::Error::custom("missing root"))?,
            )?,
            dh_seed: de_bytes_arr::<32, D::Error>(
                o.get("dh_seed")
                    .ok_or_else(|| serde::de::Error::custom("missing dh_seed"))?,
            )?,
            dh_pub: de_bytes_arr::<32, D::Error>(
                o.get("dh_pub")
                    .ok_or_else(|| serde::de::Error::custom("missing dh_pub"))?,
            )?,
            their_dh: de_opt_bytes_arr::<32, D::Error>(o, "their_dh")?,
            kem_seed: de_opt_bytes_arr::<32, D::Error>(o, "kem_seed")?,
            kem_pub: de_opt_bytes_vec(o, "kem_pub")?,
            static_kem_seed: de_opt_bytes_arr::<32, D::Error>(o, "static_kem_seed")?,
            their_static_kem: de_opt_bytes_vec(o, "their_static_kem")?,
            kem_ct: de_opt_bytes_vec(o, "kem_ct")?,
            auth_ct: de_opt_bytes_vec(o, "auth_ct")?,
            send_chain: de_opt_bytes_arr::<32, D::Error>(o, "send_chain")?,
            recv_chain: de_opt_bytes_arr::<32, D::Error>(o, "recv_chain")?,
            send_hdr_key,
            recv_hdr_key,
            prev_recv_hdr_keys,
            ns: de_req_u32(o, "ns")?,
            nr: de_req_u32(o, "nr")?,
            pn: de_req_u32(o, "pn")?,
            skipped,
            seen,
            start,
            responder_start_guard,
            retired_their_dhs,
            peer_identity,
            peer_delegation,
            self_delegation,
            bundle_a_hash: de_bytes_arr::<32, D::Error>(
                o.get("bundle_a_hash")
                    .ok_or_else(|| serde::de::Error::custom("missing bundle_a_hash"))?,
            )?,
            bundle_b_hash: de_bytes_arr::<32, D::Error>(
                o.get("bundle_b_hash")
                    .ok_or_else(|| serde::de::Error::custom("missing bundle_b_hash"))?,
            )?,
        })
    }
}

impl Zeroize for PersistedSessionState {
    fn zeroize(&mut self) {
        self.root.zeroize();
        self.dh_seed.zeroize();
        if let Some(ref mut k) = self.kem_seed {
            k.zeroize();
        }
        if let Some(ref mut k) = self.static_kem_seed {
            k.zeroize();
        }
        if let Some(ref mut c) = self.send_chain {
            c.zeroize();
        }
        if let Some(ref mut c) = self.recv_chain {
            c.zeroize();
        }
        if let Some(ref mut h) = self.send_hdr_key {
            h.zeroize();
        }
        if let Some(ref mut h) = self.recv_hdr_key {
            h.zeroize();
        }
        for h in &mut self.prev_recv_hdr_keys {
            h.zeroize();
        }
        for (_, _, kn) in &mut self.skipped {
            kn.zeroize();
        }
        if let Some(ref mut s) = self.start {
            s.zeroize();
        }
        if let Some(ref mut g) = self.responder_start_guard {
            g.1.zeroize();
            g.2.zeroize();
        }
    }
}

/// `(ek_pub, DH(kx_B, ek_pub), k_pre)` — avoids persisting long-term bundle key `kx_B`.
type StartGuard = ([u8; 32], Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

/// Outcome of opening a `0x03` session envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenOutcome {
    /// Decrypted and authenticated plaintext; session state has advanced.
    Opened(Vec<u8>),
    /// Envelope was already opened previously (safe dual-path delivery).
    Again,
    /// Envelope failed authentication, pre-filter, or formatting; state unchanged.
    Drop,
}

/// End-to-end encrypted PQ 1:1 double-ratchet session (`0x03 0x01` / `0x03 0x02`).
///
/// Implements `ZeroizeOnDrop`, redacted `Debug`, and deliberately provides **no**
/// plaintext serialization API — persist exclusively via `export_sealed` / `import_sealed`.
pub struct Session {
    cfg: NamespaceConfig,
    role: Role,
    hash: [u8; 32],
    root: Zeroizing<[u8; 32]>,
    dh_seed: Zeroizing<[u8; 32]>,
    dh_pub: [u8; 32],
    their_dh: Option<[u8; 32]>,
    kem_seed: Option<Zeroizing<[u8; 32]>>,
    kem_pub: Option<[u8; XWING_PUB_LEN]>,
    static_kem_seed: Option<Zeroizing<[u8; 32]>>,
    their_static_kem: Option<[u8; XWING_PUB_LEN]>,
    kem_ct: Option<[u8; XWING_CT_LEN]>,
    auth_ct: Option<[u8; XWING_CT_LEN]>,
    send_chain: Option<Zeroizing<[u8; 32]>>,
    recv_chain: Option<Zeroizing<[u8; 32]>>,
    send_hdr_key: Option<HeaderKeyPair>,
    recv_hdr_key: Option<HeaderKeyPair>,
    prev_recv_hdr_keys: VecDeque<HeaderKeyPair>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: BTreeMap<([u8; 32], u32), Zeroizing<[u8; 44]>>,
    skipped_order: VecDeque<([u8; 32], u32)>,
    seen: VecDeque<[u8; 16]>,
    retired_their_dhs: VecDeque<[u8; 32]>,
    start: Option<StartMaterial>,
    responder_start_guard: Option<StartGuard>,
    peer_identity: Option<Fingerprint>,
    peer_delegation: Option<PeerDelegationInfo>,
    self_delegation: Option<PeerDelegationInfo>,
    bundle_a_hash: [u8; 32],
    bundle_b_hash: [u8; 32],
}

impl Drop for Session {
    fn drop(&mut self) {
        self.skipped.clear();
        self.prev_recv_hdr_keys.clear();
        if let Some(ref mut s) = self.start {
            s.zeroize();
        }
        self.responder_start_guard = None;
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("namespace", &self.cfg.namespace())
            .field(
                "role",
                &match self.role {
                    Role::Initiator => "initiator",
                    Role::Responder => "responder",
                },
            )
            .field("secrets", &"<redacted>")
            .finish()
    }
}

/// Deterministic entropy overrides used strictly by `gen_vectors` / tests.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BeginSeeds {
    pub ek: [u8; 32],
    pub xw_encap: [u8; 64],
    pub mk_encap: [u8; 32],
    pub dh_ratchet: [u8; 32],
    pub kem_ratchet: [u8; 32],
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TurnSeeds {
    pub dh_ratchet: [u8; 32],
    pub kem_ratchet: [u8; 32],
    pub xw_encap: [u8; 64],
    pub auth_encap: [u8; 64],
}

fn bundle_digest(b: &ValidatedBundle) -> [u8; 32] {
    if let Some(ref ch) = b.cert_hash {
        transcript_hash(&[
            b"bundle-del/v1",
            &b.kx,
            &b.xw,
            &b.mk,
            &b.ed_pub,
            &b.mldsa_pub,
            &b.root_ed_pub,
            &b.root_mldsa_pub,
            ch,
        ])
    } else {
        transcript_hash(&[&b.kx, &b.xw, &b.mk, &b.ed_pub, &b.mldsa_pub])
    }
}

fn pretag_key(
    cfg: &NamespaceConfig,
    kx_b: &[u8; 32],
    xw_b: &[u8; XWING_PUB_LEN],
    mk_b: &[u8; MLKEM1024_PUB_LEN],
    context: &str,
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Vec::with_capacity(32 + XWING_PUB_LEN + MLKEM1024_PUB_LEN);
    ikm.extend_from_slice(kx_b);
    ikm.extend_from_slice(xw_b);
    ikm.extend_from_slice(mk_b);
    let info = format!("session/pretag/v1|{context}");
    hkdf_sha256_32(&ikm, cfg.namespace().as_bytes(), info.as_bytes())
}

fn compute_pre_tag(k_pre: &[u8; 32], salt_pre: &[u8; 16], ek_pub: &[u8; 32]) -> [u8; 8] {
    let mut data = [0u8; 48];
    data[..16].copy_from_slice(salt_pre);
    data[16..].copy_from_slice(ek_pub);
    let mac = hmac_sha256(k_pre, &data);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&mac[..8]);
    tag
}

fn start_hdr_key_nonce(
    cfg: &NamespaceConfig,
    ek_dh_shared: &[u8; 32],
    salt_pre: &[u8; 16],
) -> Zeroizing<Vec<u8>> {
    let info = format!("{}|session/start-hdr/v1", cfg.namespace());
    hkdf_sha256(ek_dh_shared, salt_pre, info.as_bytes(), 44)
}

fn start_hdr_aad(
    cfg: &NamespaceConfig,
    salt_pre: &[u8; 16],
    ek_pub: &[u8; 32],
    pre_tag: &[u8; 8],
) -> Vec<u8> {
    let mut aad = format!("{}|session/start-hdr-aad/v1|", cfg.namespace()).into_bytes();
    aad.extend_from_slice(salt_pre);
    aad.extend_from_slice(ek_pub);
    aad.extend_from_slice(pre_tag);
    aad
}

#[allow(clippy::too_many_arguments)]
fn start_hash(
    cfg: &NamespaceConfig,
    context: &str,
    their: &ValidatedBundle,
    me_a: &ValidatedBundle,
    ek_pub: &[u8; 32],
    ct_xw: &[u8; XWING_CT_LEN],
    ct_mk: &[u8; MLKEM1024_CT_LEN],
) -> [u8; 32] {
    if me_a.cert_hash.is_none() && their.cert_hash.is_none() {
        transcript_hash(&[
            cfg.namespace().as_bytes(),
            b"session/start/v1",
            context.as_bytes(),
            &their.kx,
            &their.xw,
            &their.mk,
            &me_a.kx,
            &me_a.xw,
            ek_pub,
            ct_xw,
            ct_mk,
            &me_a.ed_pub,
            &me_a.mldsa_pub,
            &their.ed_pub,
            &their.mldsa_pub,
        ])
    } else {
        let ch_a: &[u8] = me_a.cert_hash.as_ref().map(|c| c.as_slice()).unwrap_or(&[]);
        let ch_b: &[u8] = their
            .cert_hash
            .as_ref()
            .map(|c| c.as_slice())
            .unwrap_or(&[]);
        transcript_hash(&[
            cfg.namespace().as_bytes(),
            b"session/start-del/v1",
            context.as_bytes(),
            &their.kx,
            &their.xw,
            &their.mk,
            &me_a.kx,
            &me_a.xw,
            ek_pub,
            ct_xw,
            ct_mk,
            &me_a.ed_pub,
            &me_a.mldsa_pub,
            &me_a.root_ed_pub,
            &me_a.root_mldsa_pub,
            ch_a,
            &their.ed_pub,
            &their.mldsa_pub,
            &their.root_ed_pub,
            &their.root_mldsa_pub,
            ch_b,
        ])
    }
}

fn derive_root(
    cfg: &NamespaceConfig,
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    ss_xw: &[u8; 32],
    ss_mk: &[u8; 32],
    hash: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new([0u8; 128]);
    ikm[0..32].copy_from_slice(dh1);
    ikm[32..64].copy_from_slice(dh2);
    ikm[64..96].copy_from_slice(ss_xw);
    ikm[96..128].copy_from_slice(ss_mk);
    let info = format!("{}|session/start/v1|{}", cfg.namespace(), b64_enc(hash));
    hkdf_sha256_32(&ikm[..], &[0u8; 32], info.as_bytes())
}

fn turn_kdf(
    cfg: &NamespaceConfig,
    root: &[u8; 32],
    secrets: &[&[u8]],
    public_parts: &[&[u8]],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>, HeaderKeyPair) {
    let total: usize = secrets.iter().map(|s| s.len()).sum();
    let mut ikm = Zeroizing::new(Vec::with_capacity(total));
    for s in secrets {
        ikm.extend_from_slice(s);
    }
    let pub_hash = transcript_hash(public_parts);
    let info = format!("{}|session/turn/v1|{}", cfg.namespace(), b64_enc(&pub_hash));
    let out = hkdf_sha256(&ikm, root, info.as_bytes(), 128);
    let mut next_root = Zeroizing::new([0u8; 32]);
    let mut chain = Zeroizing::new([0u8; 32]);
    let mut hdr_enc = [0u8; 32];
    let mut hdr_tag = [0u8; 32];
    next_root.copy_from_slice(&out[0..32]);
    chain.copy_from_slice(&out[32..64]);
    hdr_enc.copy_from_slice(&out[64..96]);
    hdr_tag.copy_from_slice(&out[96..128]);
    (
        next_root,
        chain,
        HeaderKeyPair {
            enc: hdr_enc,
            tag: hdr_tag,
        },
    )
}

fn message_key(cfg: &NamespaceConfig, chain: &[u8; 32]) -> Zeroizing<[u8; 44]> {
    let step = hmac_sha256(chain, &[0x01]);
    let info = format!("{}|session/message/v1", cfg.namespace());
    let out = hkdf_sha256(&step[..], &[0u8; 32], info.as_bytes(), 44);
    let mut kn = Zeroizing::new([0u8; 44]);
    kn.copy_from_slice(&out);
    kn
}

fn next_chain(chain: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hmac_sha256(chain, &[0x02])
}

fn envelope_digest(env: &[u8]) -> [u8; 16] {
    let d = Sha256::digest(env);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

fn compute_hdr_tag(tag_key: &[u8; 32], hdr_nonce: &[u8; 12]) -> [u8; 8] {
    let mac = hmac_sha256(tag_key, hdr_nonce);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&mac[..8]);
    tag
}

impl Session {
    /// Initiates a PQ 1:1 session to `their` public bundle using caller-supplied entropy.
    /// Does not check wall-clock delegation expiry; prefer `begin_at` outside deterministic tests.
    pub fn begin(
        cfg: &NamespaceConfig,
        me: &PrivateBundle,
        my_id: Option<BundleIdentity>,
        their: &PublicBundle,
        context: &str,
        rng: &mut dyn EntropySource,
    ) -> Option<Self> {
        Self::begin_at(cfg, me, my_id, their, context, None, None, rng)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn begin_at(
        cfg: &NamespaceConfig,
        me: &PrivateBundle,
        my_id: Option<BundleIdentity>,
        their: &PublicBundle,
        context: &str,
        now_unix_s: Option<u64>,
        revocations: Option<&RevocationStore>,
        rng: &mut dyn EntropySource,
    ) -> Option<Self> {
        let mut ek = Zeroizing::new([0u8; 32]);
        let mut xw_encap = Zeroizing::new([0u8; 64]);
        let mut mk_encap = Zeroizing::new([0u8; 32]);
        let mut dh_ratchet = Zeroizing::new([0u8; 32]);
        let mut kem_ratchet = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut ek[..]);
        rng.fill_bytes(&mut xw_encap[..]);
        rng.fill_bytes(&mut mk_encap[..]);
        rng.fill_bytes(&mut dh_ratchet[..]);
        rng.fill_bytes(&mut kem_ratchet[..]);
        Self::begin_with_seeds_at(
            cfg,
            me,
            my_id,
            their,
            context,
            now_unix_s,
            revocations,
            &BeginSeeds {
                ek: *ek,
                xw_encap: *xw_encap,
                mk_encap: *mk_encap,
                dh_ratchet: *dh_ratchet,
                kem_ratchet: *kem_ratchet,
            },
        )
    }

    pub fn begin_with_seeds(
        cfg: &NamespaceConfig,
        me: &PrivateBundle,
        my_id: Option<BundleIdentity>,
        their: &PublicBundle,
        context: &str,
        seeds: &BeginSeeds,
    ) -> Option<Self> {
        Self::begin_with_seeds_at(cfg, me, my_id, their, context, None, None, seeds)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn begin_with_seeds_at(
        cfg: &NamespaceConfig,
        me: &PrivateBundle,
        my_id: Option<BundleIdentity>,
        their: &PublicBundle,
        context: &str,
        now_unix_s: Option<u64>,
        revocations: Option<&RevocationStore>,
        seeds: &BeginSeeds,
    ) -> Option<Self> {
        let their_val = their.validate_at(cfg, now_unix_s, revocations)?;
        let my_pub = me.public_bundle(my_id.clone());
        let my_val = my_pub.validate_at(cfg, now_unix_s, revocations)?;

        let dh1 = x25519_dh(&me.kx, &their_val.kx)?;
        let dh2 = x25519_dh(&seeds.ek, &their_val.kx)?;
        let (ct_xw, ss_xw) = xwing_encaps_from_seed(&their_val.xw, &seeds.xw_encap)?;
        let (ct_mk, ss_mk) = mlkem1024_encaps_from_seed(&their_val.mk, &seeds.mk_encap)?;

        let ek_pub = x25519_public(&seeds.ek);
        let hash = start_hash(cfg, context, &their_val, &my_val, &ek_pub, &ct_xw, &ct_mk);
        let root0 = derive_root(cfg, &dh1, &dh2, &ss_xw, &ss_mk, &hash);
        let dh_pub = x25519_public(&seeds.dh_ratchet);
        let dh_turn = x25519_dh(&seeds.dh_ratchet, &their_val.kx)?;
        let (root1, send_chain, send_hdr_key) = turn_kdf(cfg, &root0, &[&dh_turn[..]], &[&dh_pub]);
        let kem_pub = xwing_public(&seeds.kem_ratchet);

        let start_header = StartHeader {
            v: 1,
            kx_a: b64url_enc(&my_val.kx),
            xw_a: b64url_enc(&my_val.xw),
            mk_a: b64url_enc(&my_val.mk),
            id_a: my_id,
            ct_xw: b64_enc(&ct_xw),
            ct_mk: b64_enc(&ct_mk),
            dh: b64url_enc(&dh_pub),
            kp: b64url_enc(&kem_pub),
            pn: 0,
            n: 0,
        };

        let (peer_identity, peer_delegation) = if let Some(ref info) = their_val.delegation {
            (Some(info.root.clone()), Some(info.clone()))
        } else if their_val.ed_pub.len() == ED25519_PUB_LEN
            && their_val.mldsa_pub.len() == MLDSA65_PUB_LEN
        {
            let e: [u8; ED25519_PUB_LEN] = their_val.ed_pub.as_slice().try_into().ok()?;
            let m: [u8; MLDSA65_PUB_LEN] = their_val.mldsa_pub.as_slice().try_into().ok()?;
            (Some(fingerprint(&e, &m)), None)
        } else {
            (None, None)
        };

        Some(Self {
            cfg: cfg.clone(),
            role: Role::Initiator,
            hash,
            root: root1,
            dh_seed: Zeroizing::new(seeds.dh_ratchet),
            dh_pub,
            their_dh: Some(their_val.kx),
            kem_seed: Some(Zeroizing::new(seeds.kem_ratchet)),
            kem_pub: Some(kem_pub),
            static_kem_seed: Some(Zeroizing::new(me.xw)),
            their_static_kem: None,
            kem_ct: None,
            auth_ct: None,
            send_chain: Some(send_chain),
            recv_chain: None,
            send_hdr_key: Some(send_hdr_key),
            recv_hdr_key: None,
            prev_recv_hdr_keys: VecDeque::new(),
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: BTreeMap::new(),
            skipped_order: VecDeque::new(),
            seen: VecDeque::new(),
            retired_their_dhs: VecDeque::new(),
            start: Some(StartMaterial {
                salt_pre_unused: false,
                ek_pub,
                ek_dh_shared: *dh2,
                header: start_header,
            }),
            responder_start_guard: None,
            peer_identity,
            peer_delegation,
            self_delegation: my_val.delegation.clone(),
            bundle_a_hash: bundle_digest(&my_val),
            bundle_b_hash: bundle_digest(&their_val),
        })
    }

    pub fn can_seal(&self) -> bool {
        self.send_chain.is_some()
    }

    /// Seals `plaintext` as `0x03 0x01` (while awaiting responder's first reply) or `0x03 0x02`.
    pub fn seal(
        &mut self,
        their_bundle_for_pretag: Option<(&PublicBundle, &str)>,
        plaintext: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>, CoreError> {
        let mut nonce = [0u8; 16];
        rng.fill_bytes(&mut nonce);
        self.seal_with_nonce(their_bundle_for_pretag, plaintext, &nonce)
    }

    pub fn seal_with_nonce(
        &mut self,
        their_bundle_for_pretag: Option<(&PublicBundle, &str)>,
        plaintext: &[u8],
        nonce_bytes: &[u8; 16],
    ) -> Result<Vec<u8>, CoreError> {
        let send_chain = self
            .send_chain
            .as_ref()
            .ok_or(CoreError::NotReady("responder must open before sealing"))?;
        let kn = message_key(&self.cfg, send_chain);
        let msg_key: [u8; 32] = kn[0..32].try_into().expect("32B");
        let msg_nonce: [u8; 12] = kn[32..44].try_into().expect("12B");
        let padded = Zeroizing::new(pad(plaintext));

        let envelope = if let Some(ref start) = self.start {
            if self.ns > SESSION_START_MAX_GAP {
                return Err(CoreError::CounterOverflow);
            }
            let (their_pub, context) = their_bundle_for_pretag.ok_or(CoreError::NotReady(
                "start envelope requires target bundle and context",
            ))?;
            let their_val = their_pub
                .validate(&self.cfg)
                .ok_or(CoreError::InvalidKeyMaterial)?;
            let mut salt_pre = [0u8; 16];
            salt_pre.copy_from_slice(nonce_bytes);
            let k_pre = pretag_key(
                &self.cfg,
                &their_val.kx,
                &their_val.xw,
                &their_val.mk,
                context,
            );
            let pre_tag = compute_pre_tag(&k_pre, &salt_pre, &start.ek_pub);

            let mut hdr = start.header.clone();
            hdr.n = self.ns;
            hdr.pn = self.pn;
            let hdr_json = serde_json::to_vec(&hdr).expect("start header json");
            let sh_kn = start_hdr_key_nonce(&self.cfg, &start.ek_dh_shared, &salt_pre);
            let sh_key: [u8; 32] = sh_kn[0..32].try_into().expect("32B");
            let sh_nonce: [u8; 12] = sh_kn[32..44].try_into().expect("12B");
            let sh_aad = start_hdr_aad(&self.cfg, &salt_pre, &start.ek_pub, &pre_tag);
            let start_hdr_ct = chacha_seal(&sh_key, &sh_nonce, &sh_aad, &hdr_json);
            if start_hdr_ct.len() > SESSION_MAX_HEADER_BYTES {
                return Err(CoreError::PayloadTooLarge);
            }

            let mut payload_aad = format!("{}|session/aad/v1|", self.cfg.namespace()).into_bytes();
            payload_aad.extend_from_slice(&self.hash);
            payload_aad.extend_from_slice(&salt_pre);
            payload_aad.extend_from_slice(&start.ek_pub);
            payload_aad.extend_from_slice(&start_hdr_ct);
            let payload_ct = chacha_seal(&msg_key, &msg_nonce, &payload_aad, &padded);

            let mut out =
                Vec::with_capacity(2 + 16 + 32 + 8 + 2 + start_hdr_ct.len() + payload_ct.len());
            out.push(PREFIX_SESSION);
            out.push(SUB_START);
            out.extend_from_slice(&salt_pre);
            out.extend_from_slice(&start.ek_pub);
            out.extend_from_slice(&pre_tag);
            out.extend_from_slice(&(start_hdr_ct.len() as u16).to_be_bytes());
            out.extend_from_slice(&start_hdr_ct);
            out.extend_from_slice(&payload_ct);
            out
        } else {
            let hdr_key = self
                .send_hdr_key
                .as_ref()
                .ok_or(CoreError::NotReady("missing send header key"))?;
            let mut hdr_nonce = [0u8; 12];
            hdr_nonce.copy_from_slice(&nonce_bytes[..12]);
            let hdr_tag = compute_hdr_tag(&hdr_key.tag, &hdr_nonce);

            let hdr = OngoingHeader {
                v: 1,
                dh: b64url_enc(&self.dh_pub),
                kp: b64url_enc(&self.kem_pub.ok_or(CoreError::NotReady("missing kem_pub"))?),
                pn: self.pn,
                n: self.ns,
                kc: self.kem_ct.as_ref().map(|c| b64_enc(c)),
                ac: self.auth_ct.as_ref().map(|c| b64_enc(c)),
            };
            let hdr_json = serde_json::to_vec(&hdr).expect("ongoing header json");
            let mut hdr_aad = format!("{}|session/hdr/v1|", self.cfg.namespace()).into_bytes();
            hdr_aad.extend_from_slice(&self.hash);
            hdr_aad.extend_from_slice(&hdr_tag);
            let hdr_ct = chacha_seal(&hdr_key.enc, &hdr_nonce, &hdr_aad, &hdr_json);
            if hdr_ct.len() > SESSION_MAX_ONGOING_HEADER_BYTES {
                return Err(CoreError::PayloadTooLarge);
            }

            let mut payload_aad = format!("{}|session/aad/v1|", self.cfg.namespace()).into_bytes();
            payload_aad.extend_from_slice(&self.hash);
            payload_aad.extend_from_slice(&hdr_nonce);
            payload_aad.extend_from_slice(&hdr_ct);
            let payload_ct = chacha_seal(&msg_key, &msg_nonce, &payload_aad, &padded);

            let mut out = Vec::with_capacity(2 + 12 + 8 + 2 + hdr_ct.len() + payload_ct.len());
            out.push(PREFIX_SESSION);
            out.push(SUB_ONGOING);
            out.extend_from_slice(&hdr_nonce);
            out.extend_from_slice(&hdr_tag);
            out.extend_from_slice(&(hdr_ct.len() as u16).to_be_bytes());
            out.extend_from_slice(&hdr_ct);
            out.extend_from_slice(&payload_ct);
            out
        };

        let next = next_chain(send_chain);
        self.send_chain = Some(next);
        self.ns = self.ns.checked_add(1).ok_or(CoreError::CounterOverflow)?;
        Ok(envelope)
    }

    /// Stage-1 + Stage-2 + Stage-3 responder acceptance of a `0x03 0x01` sealed start envelope.
    /// Does not check wall-clock delegation expiry; prefer `accept_at` outside deterministic tests.
    pub fn accept(
        cfg: &NamespaceConfig,
        me: &PrivateBundle,
        my_id: Option<BundleIdentity>,
        envelope: &[u8],
        context: &str,
    ) -> Option<(Self, Vec<u8>)> {
        Self::accept_at(cfg, me, my_id, envelope, context, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn accept_at(
        cfg: &NamespaceConfig,
        me: &PrivateBundle,
        my_id: Option<BundleIdentity>,
        envelope: &[u8],
        context: &str,
        now_unix_s: Option<u64>,
        revocations: Option<&RevocationStore>,
    ) -> Option<(Self, Vec<u8>)> {
        // Check framing bounds before any public-key generation or signature verification.
        if envelope.len() < 92 || envelope[0] != PREFIX_SESSION || envelope[1] != SUB_START {
            return None;
        }
        let hdr_len = u16::from_be_bytes([envelope[58], envelope[59]]) as usize;
        if !(16..=SESSION_MAX_HEADER_BYTES).contains(&hdr_len) || envelope.len() < 60 + hdr_len + 16
        {
            return None;
        }
        let ctx = ResponderContext::new_at(cfg, me, my_id, context, now_unix_s, revocations)?;
        Self::accept_with_context_at(&ctx, envelope, now_unix_s, revocations)
    }

    /// Accepts a `0x03 0x01` start envelope using a precomputed `ResponderContext`
    /// so Stage-1 pre-filtering performs zero public-key operations on junk packets.
    pub fn accept_with_context(ctx: &ResponderContext, envelope: &[u8]) -> Option<(Self, Vec<u8>)> {
        Self::accept_with_context_at(ctx, envelope, None, None)
    }

    pub fn accept_with_context_at(
        ctx: &ResponderContext,
        envelope: &[u8],
        now_unix_s: Option<u64>,
        revocations: Option<&RevocationStore>,
    ) -> Option<(Self, Vec<u8>)> {
        let cfg = &ctx.cfg;
        let my_val = &ctx.my_val;
        let context = ctx.context.as_str();

        // Minimum: 2 + 16 + 32 + 8 + 2 + 16 + 16 = 92
        if envelope.len() < 92 || envelope[0] != PREFIX_SESSION || envelope[1] != SUB_START {
            return None;
        }
        let salt_pre: [u8; 16] = envelope[2..18].try_into().ok()?;
        let ek_pub: [u8; 32] = envelope[18..50].try_into().ok()?;
        let pre_tag: [u8; 8] = envelope[50..58].try_into().ok()?;
        let hdr_len = u16::from_be_bytes([envelope[58], envelope[59]]) as usize;
        if !(16..=SESSION_MAX_HEADER_BYTES).contains(&hdr_len) || envelope.len() < 60 + hdr_len + 16
        {
            return None;
        }
        let start_hdr_ct = &envelope[60..60 + hdr_len];
        let payload_ct = &envelope[60 + hdr_len..];

        // Stage 1 (~50 ns): constant-time pre-tag HMAC before any public-key op.
        let expected_tag = compute_pre_tag(&ctx.k_pre, &salt_pre, &ek_pub);
        if !bool::from(pre_tag.ct_eq(&expected_tag)) {
            return None;
        }

        // Stage 2 (~25 us): single X25519 DH + AEAD before any PQ KEM decapsulation.
        let dh2 = x25519_dh(&ctx.my_kx, &ek_pub)?;
        let sh_kn = start_hdr_key_nonce(cfg, &dh2, &salt_pre);
        let sh_key = Zeroizing::new(<[u8; 32]>::try_from(&sh_kn[0..32]).ok()?);
        let sh_nonce: [u8; 12] = sh_kn[32..44].try_into().ok()?;
        let sh_aad = start_hdr_aad(cfg, &salt_pre, &ek_pub, &pre_tag);
        let hdr_plain = chacha_open(&sh_key, &sh_nonce, &sh_aad, start_hdr_ct)?;
        if !check_json_depth(&hdr_plain, DEFAULT_MAX_JSON_DEPTH) {
            return None;
        }
        let hdr: StartHeader = serde_json::from_slice(&hdr_plain).ok()?;
        if hdr.v != 1 || hdr.n > SESSION_START_MAX_GAP {
            return None;
        }

        let their_a_bundle = PublicBundle {
            kx: hdr.kx_a.clone(),
            xw: hdr.xw_a.clone(),
            mk: hdr.mk_a.clone(),
            id: hdr.id_a.clone(),
        };
        let their_a_val = their_a_bundle.validate_at(cfg, now_unix_s, revocations)?;
        let kx_a = their_a_val.kx;
        let xw_a = their_a_val.xw;
        let dh_a_pub: [u8; 32] = decode_url_exact(&hdr.dh)?;
        let kp_a_pub: [u8; XWING_PUB_LEN] = decode_url_exact(&hdr.kp)?;
        let ct_xw: [u8; XWING_CT_LEN] = decode_std_exact(&hdr.ct_xw)?;
        let ct_mk: [u8; MLKEM1024_CT_LEN] = decode_std_exact(&hdr.ct_mk)?;

        let (peer_identity, peer_delegation) = if let Some(ref info) = their_a_val.delegation {
            (Some(info.root.clone()), Some(info.clone()))
        } else if their_a_val.ed_pub.len() == ED25519_PUB_LEN
            && their_a_val.mldsa_pub.len() == MLDSA65_PUB_LEN
        {
            let e: [u8; ED25519_PUB_LEN] = their_a_val.ed_pub.as_slice().try_into().ok()?;
            let m: [u8; MLDSA65_PUB_LEN] = their_a_val.mldsa_pub.as_slice().try_into().ok()?;
            (Some(fingerprint(&e, &m)), None)
        } else {
            (None, None)
        };

        // Stage 3: full PQ decapsulation and root derivation.
        let dh1 = x25519_dh(&ctx.my_kx, &kx_a)?;
        let ss_xw = xwing_decaps(&ctx.my_xw, &ct_xw)?;
        let ss_mk = mlkem1024_decaps(&ctx.my_mk, &ct_mk)?;
        let hash = start_hash(cfg, context, my_val, &their_a_val, &ek_pub, &ct_xw, &ct_mk);
        let root0 = derive_root(cfg, &dh1, &dh2, &ss_xw, &ss_mk, &hash);

        let dh_turn = x25519_dh(&ctx.my_kx, &dh_a_pub)?;
        let (root1, recv_chain, recv_hdr_key) =
            turn_kdf(cfg, &root0, &[&dh_turn[..]], &[&dh_a_pub]);

        // Advance receiving chain to hdr.n (caching skipped keys in temp).
        let mut temp_chain = recv_chain;
        let mut skipped = BTreeMap::new();
        let mut skipped_order = VecDeque::new();
        for idx in 0..hdr.n {
            let kn = message_key(cfg, &temp_chain);
            temp_chain = next_chain(&temp_chain);
            skipped.insert((dh_a_pub, idx), kn);
            skipped_order.push_back((dh_a_pub, idx));
        }
        let target_kn = message_key(cfg, &temp_chain);
        let after_chain = next_chain(&temp_chain);
        let msg_key = Zeroizing::new(<[u8; 32]>::try_from(&target_kn[0..32]).ok()?);
        let msg_nonce: [u8; 12] = target_kn[32..44].try_into().ok()?;

        let mut payload_aad = format!("{}|session/aad/v1|", cfg.namespace()).into_bytes();
        payload_aad.extend_from_slice(&hash);
        payload_aad.extend_from_slice(&salt_pre);
        payload_aad.extend_from_slice(&ek_pub);
        payload_aad.extend_from_slice(start_hdr_ct);
        let padded = chacha_open(&msg_key, &msg_nonce, &payload_aad, payload_ct)?;
        let plain = unpad(&padded)?;

        let bundle_a_hash = bundle_digest(&their_a_val);
        let bundle_b_hash = bundle_digest(my_val);

        let mut session = Self {
            cfg: cfg.clone(),
            role: Role::Responder,
            hash,
            root: root1,
            dh_seed: Zeroizing::new([0u8; 32]),
            dh_pub: my_val.kx,
            their_dh: Some(dh_a_pub),
            kem_seed: None,
            kem_pub: None,
            static_kem_seed: None,
            their_static_kem: Some(xw_a),
            kem_ct: None,
            auth_ct: None,
            send_chain: None,
            recv_chain: Some(after_chain),
            send_hdr_key: None,
            recv_hdr_key: Some(recv_hdr_key),
            prev_recv_hdr_keys: VecDeque::new(),
            ns: 0,
            nr: hdr.n + 1,
            pn: 0,
            skipped,
            skipped_order,
            seen: VecDeque::new(),
            retired_their_dhs: VecDeque::new(),
            start: None,
            responder_start_guard: Some((ek_pub, dh2, Zeroizing::new(*ctx.k_pre))),
            peer_identity,
            peer_delegation,
            self_delegation: my_val.delegation.clone(),
            bundle_a_hash,
            bundle_b_hash,
        };
        session.pending_their_kp_set(kp_a_pub);
        session.record_seen(envelope_digest(envelope));
        Some((session, plain))
    }

    fn pending_their_kp_set(&mut self, kp: [u8; XWING_PUB_LEN]) {
        // Stash inside kem_pub while responder has not yet sent its first turn.
        if self.role == Role::Responder && self.send_chain.is_none() {
            self.kem_pub = Some(kp);
        }
    }

    /// Completes the responder's first send turn (required before calling `seal` on Responder).
    pub fn prepare_responder_turn(&mut self, rng: &mut dyn EntropySource) -> Result<(), CoreError> {
        let mut dh = Zeroizing::new([0u8; 32]);
        let mut kem = Zeroizing::new([0u8; 32]);
        let mut xw_e = Zeroizing::new([0u8; 64]);
        let mut au_e = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut dh[..]);
        rng.fill_bytes(&mut kem[..]);
        rng.fill_bytes(&mut xw_e[..]);
        rng.fill_bytes(&mut au_e[..]);
        self.prepare_responder_turn_with_seeds(&TurnSeeds {
            dh_ratchet: *dh,
            kem_ratchet: *kem,
            xw_encap: *xw_e,
            auth_encap: *au_e,
        })
    }

    pub fn prepare_responder_turn_with_seeds(
        &mut self,
        seeds: &TurnSeeds,
    ) -> Result<(), CoreError> {
        if self.role != Role::Responder || self.send_chain.is_some() {
            return Ok(());
        }
        let their_dh = self
            .their_dh
            .ok_or(CoreError::NotReady("missing their_dh"))?;
        let their_kp = self
            .kem_pub
            .ok_or(CoreError::NotReady("missing their_kp"))?;
        let their_static_xw = self
            .their_static_kem
            .ok_or(CoreError::NotReady("missing their_static_kem"))?;

        let dh_pub = x25519_public(&seeds.dh_ratchet);
        let dh2 =
            x25519_dh(&seeds.dh_ratchet, &their_dh).ok_or(CoreError::CryptoFailure("bad dh"))?;
        let (ct_kc, ss_kc) = xwing_encaps_from_seed(&their_kp, &seeds.xw_encap)
            .ok_or(CoreError::CryptoFailure("bad kp"))?;
        let (ct_ac, ss_ac) = xwing_encaps_from_seed(&their_static_xw, &seeds.auth_encap)
            .ok_or(CoreError::CryptoFailure("bad static xw"))?;

        // Notice: send_hdr_key uses the recv_hdr_key already shared with initiator from root1!
        let shared_hdr_key = self
            .recv_hdr_key
            .clone()
            .ok_or(CoreError::NotReady("missing shared header key"))?;

        let (next_root, send_chain, next_recv_hdr_key) = turn_kdf(
            &self.cfg,
            &self.root,
            &[&dh2[..], &ss_kc[..], &ss_ac[..]],
            &[&dh_pub, &ct_kc[..], &ct_ac[..]],
        );

        self.root = next_root;
        self.dh_seed = Zeroizing::new(seeds.dh_ratchet);
        self.dh_pub = dh_pub;
        self.kem_seed = Some(Zeroizing::new(seeds.kem_ratchet));
        self.kem_pub = Some(xwing_public(&seeds.kem_ratchet));
        self.kem_ct = Some(ct_kc);
        self.auth_ct = Some(ct_ac);
        self.send_chain = Some(send_chain);
        self.send_hdr_key = Some(shared_hdr_key);
        self.push_prev_recv_hdr_key(next_recv_hdr_key.clone());
        self.recv_hdr_key = Some(next_recv_hdr_key);
        self.ns = 0;
        self.pn = 0;
        Ok(())
    }

    fn push_prev_recv_hdr_key(&mut self, key: HeaderKeyPair) {
        if self.prev_recv_hdr_keys.len() >= MAX_PREV_HEADER_KEYS {
            if let Some(mut old) = self.prev_recv_hdr_keys.pop_front() {
                old.zeroize();
            }
        }
        self.prev_recv_hdr_keys.push_back(key);
    }

    fn record_seen(&mut self, digest: [u8; 16]) {
        if self.seen.len() >= SESSION_MAX_SEEN {
            self.seen.pop_front();
        }
        self.seen.push_back(digest);
    }

    /// Checks whether a `0x03 0x02` ongoing envelope matches this session's current or recent
    /// receiving header tag key in O(1) without revealing any cleartext session ID.
    pub fn matches_header_tag(&self, envelope: &[u8]) -> bool {
        if envelope.len() < 24 || envelope[0] != PREFIX_SESSION || envelope[1] != SUB_ONGOING {
            return false;
        }
        let Ok(hdr_nonce): Result<[u8; 12], _> = envelope[2..14].try_into() else {
            return false;
        };
        let Ok(hdr_tag): Result<[u8; 8], _> = envelope[14..22].try_into() else {
            return false;
        };
        self.candidate_header_keys()
            .into_iter()
            .any(|k| bool::from(hdr_tag.ct_eq(&compute_hdr_tag(&k.tag, &hdr_nonce))))
    }

    fn candidate_header_keys(&self) -> Vec<HeaderKeyPair> {
        let mut keys = Vec::new();
        if let Some(ref k) = self.recv_hdr_key {
            keys.push(k.clone());
        }
        // Only the initiator awaiting the responder's first reply shares send_hdr_key (HK1).
        if self.role == Role::Initiator && self.recv_hdr_key.is_none() {
            if let Some(ref k) = self.send_hdr_key {
                keys.push(k.clone());
            }
        }
        for k in &self.prev_recv_hdr_keys {
            keys.push(k.clone());
        }
        keys
    }

    /// Opens an ongoing `0x03 0x02` envelope (or a late duplicate `0x03 0x01`).
    pub fn open(&mut self, envelope: &[u8], rng: &mut dyn EntropySource) -> OpenOutcome {
        let mut turn_seeds = Zeroizing::new([0u8; 192]);
        rng.fill_bytes(&mut turn_seeds[..]);
        let ts = TurnSeeds {
            dh_ratchet: turn_seeds[0..32].try_into().expect("32"),
            kem_ratchet: turn_seeds[32..64].try_into().expect("32"),
            xw_encap: turn_seeds[64..128].try_into().expect("64"),
            auth_encap: turn_seeds[128..192].try_into().expect("64"),
        };
        self.open_with_seeds(envelope, &ts)
    }

    pub fn open_with_seeds(&mut self, envelope: &[u8], next_turn_seeds: &TurnSeeds) -> OpenOutcome {
        let digest = envelope_digest(envelope);
        if self.seen.contains(&digest) {
            return OpenOutcome::Again;
        }
        if envelope.len() >= 92 && envelope[0] == PREFIX_SESSION && envelope[1] == SUB_START {
            return self.open_late_start(envelope, digest);
        }
        if envelope.len() < 40 || envelope[0] != PREFIX_SESSION || envelope[1] != SUB_ONGOING {
            return OpenOutcome::Drop;
        }
        let Ok(hdr_nonce): Result<[u8; 12], _> = envelope[2..14].try_into() else {
            return OpenOutcome::Drop;
        };
        let Ok(hdr_tag): Result<[u8; 8], _> = envelope[14..22].try_into() else {
            return OpenOutcome::Drop;
        };
        let hdr_len = u16::from_be_bytes([envelope[22], envelope[23]]) as usize;
        if !(16..=SESSION_MAX_ONGOING_HEADER_BYTES).contains(&hdr_len)
            || envelope.len() < 24 + hdr_len + 16
        {
            return OpenOutcome::Drop;
        }
        let hdr_ct = &envelope[24..24 + hdr_len];
        let payload_ct = &envelope[24 + hdr_len..];

        let mut hdr_aad = format!("{}|session/hdr/v1|", self.cfg.namespace()).into_bytes();
        hdr_aad.extend_from_slice(&self.hash);
        hdr_aad.extend_from_slice(&hdr_tag);

        let mut decrypted_hdr = None;
        for k in self.candidate_header_keys() {
            if bool::from(hdr_tag.ct_eq(&compute_hdr_tag(&k.tag, &hdr_nonce))) {
                if let Some(pt) = chacha_open(&k.enc, &hdr_nonce, &hdr_aad, hdr_ct) {
                    decrypted_hdr = Some(pt);
                    break;
                }
            }
        }
        let Some(hdr_plain) = decrypted_hdr else {
            return OpenOutcome::Drop;
        };
        if !check_json_depth(&hdr_plain, DEFAULT_MAX_JSON_DEPTH) {
            return OpenOutcome::Drop;
        }
        let Ok(hdr) = serde_json::from_slice::<OngoingHeader>(&hdr_plain) else {
            return OpenOutcome::Drop;
        };
        if hdr.v != 1 {
            return OpenOutcome::Drop;
        }
        let Some(hdr_dh) = decode_url_exact::<32>(&hdr.dh) else {
            return OpenOutcome::Drop;
        };
        let Some(hdr_kp) = decode_url_exact::<XWING_PUB_LEN>(&hdr.kp) else {
            return OpenOutcome::Drop;
        };

        let mut payload_aad = format!("{}|session/aad/v1|", self.cfg.namespace()).into_bytes();
        payload_aad.extend_from_slice(&self.hash);
        payload_aad.extend_from_slice(&hdr_nonce);
        payload_aad.extend_from_slice(hdr_ct);

        // Case 1: skipped key from earlier packet.
        let slot = (hdr_dh, hdr.n);
        if let Some(kn) = self.skipped.get(&slot) {
            let msg_key: [u8; 32] = kn[0..32].try_into().expect("32B");
            let msg_nonce: [u8; 12] = kn[32..44].try_into().expect("12B");
            let Some(padded) = chacha_open(&msg_key, &msg_nonce, &payload_aad, payload_ct) else {
                return OpenOutcome::Drop;
            };
            let Some(plain) = unpad(&padded) else {
                return OpenOutcome::Drop;
            };
            if let Some(mut old) = self.skipped.remove(&slot) {
                old.zeroize();
            }
            self.skipped_order.retain(|s| s != &slot);
            self.record_seen(digest);
            return OpenOutcome::Opened(plain);
        }

        // Case 2: same receiving turn.
        if self.recv_chain.is_some() && self.their_dh == Some(hdr_dh) {
            let nr = self.nr;
            if hdr.n < nr || hdr.n - nr > SESSION_MAX_GAP {
                return OpenOutcome::Drop;
            }
            let mut temp_chain = self.recv_chain.clone().expect("some");
            let mut new_skipped = Vec::new();
            for idx in nr..hdr.n {
                let kn = message_key(&self.cfg, &temp_chain);
                temp_chain = next_chain(&temp_chain);
                if hdr.n - idx <= SESSION_MAX_SKIP_RECENT as u32 {
                    new_skipped.push(((hdr_dh, idx), kn));
                }
            }
            let target_kn = message_key(&self.cfg, &temp_chain);
            let after_chain = next_chain(&temp_chain);
            let msg_key: [u8; 32] = target_kn[0..32].try_into().expect("32B");
            let msg_nonce: [u8; 12] = target_kn[32..44].try_into().expect("12B");
            let Some(padded) = chacha_open(&msg_key, &msg_nonce, &payload_aad, payload_ct) else {
                return OpenOutcome::Drop;
            };
            let Some(plain) = unpad(&padded) else {
                return OpenOutcome::Drop;
            };
            self.recv_chain = Some(after_chain);
            self.nr = hdr.n + 1;
            for (s, k) in new_skipped {
                self.insert_skipped(s, k);
            }
            self.record_seen(digest);
            return OpenOutcome::Opened(plain);
        }

        // Case 3: ratchet turn! Reject premature turn before responder's first reply,
        // self-reflection, and retired remote DH keys.
        if self.role == Role::Responder && self.send_chain.is_none() {
            return OpenOutcome::Drop;
        }
        if hdr_dh == self.dh_pub || self.retired_their_dhs.contains(&hdr_dh) {
            return OpenOutcome::Drop;
        }
        let Some(dh_in) = x25519_dh(&self.dh_seed, &hdr_dh) else {
            return OpenOutcome::Drop;
        };
        let owed_kem = self.kem_seed.is_some();
        let ss_kc = match (owed_kem, &hdr.kc) {
            (true, Some(kc_b64)) => {
                let Some(ct) = decode_std_exact::<XWING_CT_LEN>(kc_b64) else {
                    return OpenOutcome::Drop;
                };
                let Some(ss) = xwing_decaps(self.kem_seed.as_ref().expect("some"), &ct) else {
                    return OpenOutcome::Drop;
                };
                Some((ss, ct))
            }
            (false, None) => None,
            _ => return OpenOutcome::Drop,
        };
        let first_answer = self.role == Role::Initiator && self.recv_chain.is_none();
        let ss_ac = match (first_answer, &hdr.ac) {
            (true, Some(ac_b64)) => {
                let Some(ct) = decode_std_exact::<XWING_CT_LEN>(ac_b64) else {
                    return OpenOutcome::Drop;
                };
                let Some(ss) = xwing_decaps(self.static_kem_seed.as_ref().expect("some"), &ct)
                else {
                    return OpenOutcome::Drop;
                };
                Some((ss, ct))
            }
            (false, None) => None,
            _ => return OpenOutcome::Drop,
        };

        // Also skip remaining packets on previous receiving chain if any.
        let mut prev_skipped = Vec::new();
        if let (Some(prev_chain), Some(prev_dh)) = (&self.recv_chain, self.their_dh) {
            if hdr.pn < self.nr || hdr.pn - self.nr > SESSION_MAX_GAP {
                return OpenOutcome::Drop;
            }
            let mut tc = prev_chain.clone();
            for idx in self.nr..hdr.pn {
                let kn = message_key(&self.cfg, &tc);
                tc = next_chain(&tc);
                if hdr.pn - idx <= SESSION_MAX_SKIP_RECENT as u32 {
                    prev_skipped.push(((prev_dh, idx), kn));
                }
            }
        }

        let mut in_secrets: Vec<&[u8]> = vec![&dh_in[..]];
        let mut in_pubs: Vec<&[u8]> = vec![&hdr_dh[..]];
        if let Some((ref ss, ref ct)) = ss_kc {
            in_secrets.push(&ss[..]);
            in_pubs.push(&ct[..]);
        }
        if let Some((ref ss, ref ct)) = ss_ac {
            in_secrets.push(&ss[..]);
            in_pubs.push(&ct[..]);
        }
        let (root_after_recv, recv_chain, shared_next_send_hdr_key) =
            turn_kdf(&self.cfg, &self.root, &in_secrets, &in_pubs);

        if hdr.n > SESSION_MAX_GAP {
            return OpenOutcome::Drop;
        }
        let mut temp_recv = recv_chain;
        let mut cur_skipped = Vec::new();
        for idx in 0..hdr.n {
            let kn = message_key(&self.cfg, &temp_recv);
            temp_recv = next_chain(&temp_recv);
            if hdr.n - idx <= SESSION_MAX_SKIP_RECENT as u32 {
                cur_skipped.push(((hdr_dh, idx), kn));
            }
        }
        let target_kn = message_key(&self.cfg, &temp_recv);
        let after_recv_chain = next_chain(&temp_recv);
        let msg_key: [u8; 32] = target_kn[0..32].try_into().expect("32B");
        let msg_nonce: [u8; 12] = target_kn[32..44].try_into().expect("12B");

        let Some(padded) = chacha_open(&msg_key, &msg_nonce, &payload_aad, payload_ct) else {
            return OpenOutcome::Drop;
        };
        let Some(plain) = unpad(&padded) else {
            return OpenOutcome::Drop;
        };

        // Precompute our new send ratchet turn using `next_turn_seeds`.
        let my_next_dh_pub = x25519_public(&next_turn_seeds.dh_ratchet);
        let Some(dh_out) = x25519_dh(&next_turn_seeds.dh_ratchet, &hdr_dh) else {
            return OpenOutcome::Drop;
        };
        let Some((ct_kc_out, ss_kc_out)) =
            xwing_encaps_from_seed(&hdr_kp, &next_turn_seeds.xw_encap)
        else {
            return OpenOutcome::Drop;
        };
        let (root_after_send, send_chain, next_recv_hdr_key) = turn_kdf(
            &self.cfg,
            &root_after_recv,
            &[&dh_out[..], &ss_kc_out[..]],
            &[&my_next_dh_pub[..], &ct_kc_out[..]],
        );

        // Commit state strictly after AEAD + unpad succeed!
        self.start = None;
        if first_answer {
            self.static_kem_seed = None;
            if let Some(old_s) = self.send_hdr_key.take() {
                self.push_prev_recv_hdr_key(old_s);
            }
        }
        if let Some(prev_dh) = self.their_dh.replace(hdr_dh) {
            if prev_dh != hdr_dh {
                if self.retired_their_dhs.len() >= 64 {
                    self.retired_their_dhs.pop_front();
                }
                self.retired_their_dhs.push_back(prev_dh);
            }
        }
        self.root = root_after_send;
        self.dh_seed = Zeroizing::new(next_turn_seeds.dh_ratchet);
        self.dh_pub = my_next_dh_pub;
        self.kem_seed = Some(Zeroizing::new(next_turn_seeds.kem_ratchet));
        self.kem_pub = Some(xwing_public(&next_turn_seeds.kem_ratchet));
        self.kem_ct = Some(ct_kc_out);
        self.auth_ct = None;
        self.send_chain = Some(send_chain);
        self.recv_chain = Some(after_recv_chain);
        if let Some(old_r) = self.recv_hdr_key.take() {
            self.push_prev_recv_hdr_key(old_r);
        }
        self.send_hdr_key = Some(shared_next_send_hdr_key);
        self.recv_hdr_key = Some(next_recv_hdr_key);
        self.pn = self.ns;
        self.ns = 0;
        self.nr = hdr.n + 1;
        for (s, k) in prev_skipped {
            self.insert_skipped(s, k);
        }
        for (s, k) in cur_skipped {
            self.insert_skipped(s, k);
        }
        self.record_seen(digest);
        OpenOutcome::Opened(plain)
    }

    fn insert_skipped(&mut self, slot: ([u8; 32], u32), key: Zeroizing<[u8; 44]>) {
        self.skipped.insert(slot, key);
        self.skipped_order.push_back(slot);
        while self.skipped_order.len() > SESSION_MAX_SKIP_KEPT {
            if let Some(oldest) = self.skipped_order.pop_front() {
                if let Some(mut old_k) = self.skipped.remove(&oldest) {
                    old_k.zeroize();
                }
            }
        }
    }

    /// 60-digit safety number (12 groups of 5 digits) identical on both ends iff no MITM.
    pub fn safety_number(&self) -> Vec<String> {
        let (min_b, max_b) = if self.bundle_a_hash <= self.bundle_b_hash {
            (&self.bundle_a_hash, &self.bundle_b_hash)
        } else {
            (&self.bundle_b_hash, &self.bundle_a_hash)
        };
        let digest = transcript_hash_512(&[
            self.cfg.namespace().as_bytes(),
            b"session/safety/v1",
            &self.hash,
            min_b,
            max_b,
        ]);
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

    /// Returns the peer's verified effective identity fingerprint (root when delegated), if present.
    pub fn peer_identity(&self) -> Option<&Fingerprint> {
        self.peer_identity.as_ref()
    }

    /// Returns the peer's verified delegation metadata, if the peer authenticated with a `DelegationCert`.
    pub fn peer_delegation(&self) -> Option<&PeerDelegationInfo> {
        self.peer_delegation.as_ref()
    }

    /// Checks whether any delegation bound to this session (peer or local) remains
    /// unrevoked and within its validity window.
    pub fn is_delegation_valid(
        &self,
        now_unix_s: Option<u64>,
        revocations: Option<&RevocationStore>,
    ) -> bool {
        for d in [self.peer_delegation.as_ref(), self.self_delegation.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Some(now) = now_unix_s {
                if now >= d.expires_at {
                    return false;
                }
            }
            if let Some(store) = revocations {
                if store.is_delegation_revoked(d) || !store.can_record_revocation(&d.root.hex) {
                    return false;
                }
            }
        }
        true
    }

    /// Returns whether the session's delegation(s) remain valid at `now_unix_s`.
    pub fn peer_delegation_valid(
        &self,
        now_unix_s: u64,
        revocations: Option<&RevocationStore>,
    ) -> bool {
        self.is_delegation_valid(Some(now_unix_s), revocations)
    }

    /// Seals a frame only if any session delegation remains valid.
    pub fn seal_at(
        &mut self,
        their_bundle_for_pretag: Option<(&PublicBundle, &str)>,
        plaintext: &[u8],
        now_unix_s: Option<u64>,
        revocations: Option<&RevocationStore>,
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>, CoreError> {
        if !self.is_delegation_valid(now_unix_s, revocations) {
            return Err(CoreError::InvalidInput(
                "session delegation expired or revoked",
            ));
        }
        self.seal(their_bundle_for_pretag, plaintext, rng)
    }

    /// Opens a frame only if any session delegation remains valid.
    pub fn open_at(
        &mut self,
        envelope: &[u8],
        now_unix_s: Option<u64>,
        revocations: Option<&RevocationStore>,
        rng: &mut dyn EntropySource,
    ) -> OpenOutcome {
        if !self.is_delegation_valid(now_unix_s, revocations) {
            return OpenOutcome::Drop;
        }
        self.open(envelope, rng)
    }

    fn open_late_start(&mut self, envelope: &[u8], digest: [u8; 16]) -> OpenOutcome {
        let Some((expected_ek_pub, ref dh2, ref k_pre)) = self.responder_start_guard else {
            return OpenOutcome::Drop;
        };
        let Ok(salt_pre): Result<[u8; 16], _> = envelope[2..18].try_into() else {
            return OpenOutcome::Drop;
        };
        let Ok(ek_pub): Result<[u8; 32], _> = envelope[18..50].try_into() else {
            return OpenOutcome::Drop;
        };
        if !bool::from(ek_pub.ct_eq(&expected_ek_pub)) {
            return OpenOutcome::Drop;
        }
        let Ok(pre_tag): Result<[u8; 8], _> = envelope[50..58].try_into() else {
            return OpenOutcome::Drop;
        };
        let hdr_len = u16::from_be_bytes([envelope[58], envelope[59]]) as usize;
        if !(16..=SESSION_MAX_HEADER_BYTES).contains(&hdr_len) || envelope.len() < 60 + hdr_len + 16
        {
            return OpenOutcome::Drop;
        }
        let start_hdr_ct = &envelope[60..60 + hdr_len];
        let payload_ct = &envelope[60 + hdr_len..];

        // Stage 1: constant-time pre-tag check.
        let expected_tag = compute_pre_tag(k_pre, &salt_pre, &ek_pub);
        if !bool::from(pre_tag.ct_eq(&expected_tag)) {
            return OpenOutcome::Drop;
        }
        // Stage 2: precomputed DH(kx_B, ek_pub) + start header AEAD (zero long-term key stored).
        let sh_kn = start_hdr_key_nonce(&self.cfg, dh2, &salt_pre);
        let sh_key = Zeroizing::new(<[u8; 32]>::try_from(&sh_kn[0..32]).expect("32B"));
        let sh_nonce: [u8; 12] = sh_kn[32..44].try_into().expect("12B");
        let sh_aad = start_hdr_aad(&self.cfg, &salt_pre, &ek_pub, &pre_tag);
        let Some(hdr_plain) = chacha_open(&sh_key, &sh_nonce, &sh_aad, start_hdr_ct) else {
            return OpenOutcome::Drop;
        };
        if !check_json_depth(&hdr_plain, DEFAULT_MAX_JSON_DEPTH) {
            return OpenOutcome::Drop;
        }
        let Ok(hdr) = serde_json::from_slice::<StartHeader>(&hdr_plain) else {
            return OpenOutcome::Drop;
        };
        if hdr.v != 1 || hdr.n > SESSION_START_MAX_GAP {
            return OpenOutcome::Drop;
        }
        let Some(hdr_dh) = decode_url_exact::<32>(&hdr.dh) else {
            return OpenOutcome::Drop;
        };

        let mut payload_aad = format!("{}|session/aad/v1|", self.cfg.namespace()).into_bytes();
        payload_aad.extend_from_slice(&self.hash);
        payload_aad.extend_from_slice(&salt_pre);
        payload_aad.extend_from_slice(&ek_pub);
        payload_aad.extend_from_slice(start_hdr_ct);

        let slot = (hdr_dh, hdr.n);
        if let Some(kn) = self.skipped.get(&slot) {
            let msg_key: [u8; 32] = kn[0..32].try_into().expect("32B");
            let msg_nonce: [u8; 12] = kn[32..44].try_into().expect("12B");
            let Some(padded) = chacha_open(&msg_key, &msg_nonce, &payload_aad, payload_ct) else {
                return OpenOutcome::Drop;
            };
            let Some(plain) = unpad(&padded) else {
                return OpenOutcome::Drop;
            };
            if let Some(mut old) = self.skipped.remove(&slot) {
                old.zeroize();
            }
            self.skipped_order.retain(|s| s != &slot);
            self.record_seen(digest);
            return OpenOutcome::Opened(plain);
        }

        if self.recv_chain.is_some() && self.their_dh == Some(hdr_dh) && hdr.n >= self.nr {
            let nr = self.nr;
            if hdr.n - nr > SESSION_START_MAX_GAP {
                return OpenOutcome::Drop;
            }
            let mut temp_chain = self.recv_chain.clone().expect("some");
            let mut new_skipped = Vec::new();
            for idx in nr..hdr.n {
                let kn = message_key(&self.cfg, &temp_chain);
                temp_chain = next_chain(&temp_chain);
                new_skipped.push(((hdr_dh, idx), kn));
            }
            let target_kn = message_key(&self.cfg, &temp_chain);
            let after_chain = next_chain(&temp_chain);
            let msg_key: [u8; 32] = target_kn[0..32].try_into().expect("32B");
            let msg_nonce: [u8; 12] = target_kn[32..44].try_into().expect("12B");
            let Some(padded) = chacha_open(&msg_key, &msg_nonce, &payload_aad, payload_ct) else {
                return OpenOutcome::Drop;
            };
            let Some(plain) = unpad(&padded) else {
                return OpenOutcome::Drop;
            };
            self.recv_chain = Some(after_chain);
            self.nr = hdr.n + 1;
            for (s, k) in new_skipped {
                self.insert_skipped(s, k);
            }
            self.record_seen(digest);
            return OpenOutcome::Opened(plain);
        }

        OpenOutcome::Drop
    }

    /// Exposes the 32-byte session hash (used strictly in golden vector assertions).
    pub fn session_hash(&self) -> [u8; 32] {
        self.hash
    }

    fn to_persisted(&self) -> PersistedSessionState {
        PersistedSessionState {
            namespace: self.cfg.namespace().to_string(),
            storage_prefix: self.cfg.storage_prefix().to_string(),
            role: self.role,
            hash: self.hash,
            root: *self.root,
            dh_seed: *self.dh_seed,
            dh_pub: self.dh_pub,
            their_dh: self.their_dh,
            kem_seed: self.kem_seed.as_ref().map(|s| **s),
            kem_pub: self.kem_pub.map(|p| p.to_vec()),
            static_kem_seed: self.static_kem_seed.as_ref().map(|s| **s),
            their_static_kem: self.their_static_kem.map(|p| p.to_vec()),
            kem_ct: self.kem_ct.map(|c| c.to_vec()),
            auth_ct: self.auth_ct.map(|c| c.to_vec()),
            send_chain: self.send_chain.as_ref().map(|c| **c),
            recv_chain: self.recv_chain.as_ref().map(|c| **c),
            send_hdr_key: self.send_hdr_key.clone(),
            recv_hdr_key: self.recv_hdr_key.clone(),
            prev_recv_hdr_keys: self.prev_recv_hdr_keys.iter().cloned().collect(),
            ns: self.ns,
            nr: self.nr,
            pn: self.pn,
            skipped: self
                .skipped_order
                .iter()
                .filter_map(|s| self.skipped.get(s).map(|k| (s.0.to_vec(), s.1, k.to_vec())))
                .collect(),
            seen: self.seen.iter().copied().collect(),
            start: self.start.clone(),
            responder_start_guard: self
                .responder_start_guard
                .as_ref()
                .map(|(ek, dh2, kp)| (*ek, **dh2, **kp)),
            retired_their_dhs: self.retired_their_dhs.iter().copied().collect(),
            peer_identity: self.peer_identity.clone(),
            peer_delegation: self.peer_delegation.clone(),
            self_delegation: self.self_delegation.clone(),
            bundle_a_hash: self.bundle_a_hash,
            bundle_b_hash: self.bundle_b_hash,
        }
    }

    fn from_persisted(
        cfg: &NamespaceConfig,
        mut p: PersistedSessionState,
    ) -> Result<Self, CoreError> {
        if p.namespace != cfg.namespace() || p.storage_prefix != cfg.storage_prefix() {
            p.zeroize();
            return Err(CoreError::SealedStateRejected("namespace/prefix mismatch"));
        }
        let kem_pub = match &p.kem_pub {
            Some(v) => Some(
                v.as_slice()
                    .try_into()
                    .map_err(|_| CoreError::SealedStateRejected("bad kem_pub"))?,
            ),
            None => None,
        };
        let their_static_kem = match &p.their_static_kem {
            Some(v) => Some(
                v.as_slice()
                    .try_into()
                    .map_err(|_| CoreError::SealedStateRejected("bad their_static_kem"))?,
            ),
            None => None,
        };
        let kem_ct = match &p.kem_ct {
            Some(v) => Some(
                v.as_slice()
                    .try_into()
                    .map_err(|_| CoreError::SealedStateRejected("bad kem_ct"))?,
            ),
            None => None,
        };
        let auth_ct = match &p.auth_ct {
            Some(v) => Some(
                v.as_slice()
                    .try_into()
                    .map_err(|_| CoreError::SealedStateRejected("bad auth_ct"))?,
            ),
            None => None,
        };
        let mut skipped = BTreeMap::new();
        let mut skipped_order = VecDeque::new();
        for (dh_v, n, kn) in &p.skipped {
            let dh: [u8; 32] = dh_v
                .as_slice()
                .try_into()
                .map_err(|_| CoreError::SealedStateRejected("bad skipped dh"))?;
            let kn: [u8; 44] = kn
                .as_slice()
                .try_into()
                .map_err(|_| CoreError::SealedStateRejected("bad skipped key"))?;
            skipped.insert((dh, *n), Zeroizing::new(kn));
            skipped_order.push_back((dh, *n));
        }

        let session = Self {
            cfg: cfg.clone(),
            role: p.role,
            hash: p.hash,
            root: Zeroizing::new(p.root),
            dh_seed: Zeroizing::new(p.dh_seed),
            dh_pub: p.dh_pub,
            their_dh: p.their_dh,
            kem_seed: p.kem_seed.map(Zeroizing::new),
            kem_pub,
            static_kem_seed: p.static_kem_seed.map(Zeroizing::new),
            their_static_kem,
            kem_ct,
            auth_ct,
            send_chain: p.send_chain.map(Zeroizing::new),
            recv_chain: p.recv_chain.map(Zeroizing::new),
            send_hdr_key: p.send_hdr_key.clone(),
            recv_hdr_key: p.recv_hdr_key.clone(),
            prev_recv_hdr_keys: p.prev_recv_hdr_keys.iter().cloned().collect(),
            ns: p.ns,
            nr: p.nr,
            pn: p.pn,
            skipped,
            skipped_order,
            seen: p.seen.iter().copied().collect(),
            retired_their_dhs: p.retired_their_dhs.iter().copied().collect(),
            start: p.start.clone(),
            responder_start_guard: p
                .responder_start_guard
                .map(|(ek, dh2, kp)| (ek, Zeroizing::new(dh2), Zeroizing::new(kp))),
            peer_identity: p.peer_identity.clone(),
            peer_delegation: p.peer_delegation.clone(),
            self_delegation: p.self_delegation.clone(),
            bundle_a_hash: p.bundle_a_hash,
            bundle_b_hash: p.bundle_b_hash,
        };
        p.zeroize();
        Ok(session)
    }

    /// Encrypted-only state persistence with monotonic anti-rollback protection.
    pub fn export_sealed(
        &self,
        storage_key: &[u8; 32],
        guard: &mut SealedStateGuard,
        rng: &mut dyn EntropySource,
    ) -> Result<(Vec<u8>, u64, [u8; 16]), CoreError> {
        let mut state = self.to_persisted();
        let json = Zeroizing::new(serde_json::to_vec(&state).expect("session state json"));
        state.zeroize();
        export_sealed(&self.cfg, storage_key, guard, &json, rng)
    }

    pub fn export_sealed_deterministic(
        &self,
        storage_key: &[u8; 32],
        guard: &mut SealedStateGuard,
        nonce: &[u8; 12],
        save_token: &[u8; 16],
    ) -> Result<(Vec<u8>, u64, [u8; 16]), CoreError> {
        let mut state = self.to_persisted();
        let json = Zeroizing::new(serde_json::to_vec(&state).expect("session state json"));
        state.zeroize();
        export_sealed_with_entropy(&self.cfg, storage_key, guard, &json, nonce, save_token)
    }

    pub fn import_sealed(
        cfg: &NamespaceConfig,
        storage_key: &[u8; 32],
        blob: &[u8],
        expected: &SealedStateGuard,
    ) -> Result<(Self, SealedStateGuard), CoreError> {
        let (plain, next_guard) = import_sealed(cfg, storage_key, blob, expected)?;
        if !check_json_depth(&plain, DEFAULT_MAX_JSON_DEPTH) {
            return Err(CoreError::SealedStateRejected("json depth exceeded"));
        }
        let persisted: PersistedSessionState = serde_json::from_slice(&plain)
            .map_err(|_| CoreError::SealedStateRejected("invalid state json"))?;
        let session = Self::from_persisted(cfg, persisted)?;
        Ok((session, next_guard))
    }

    /// Imports a sealed session and rejects it if its delegation is expired or revoked.
    pub fn import_sealed_at(
        cfg: &NamespaceConfig,
        storage_key: &[u8; 32],
        blob: &[u8],
        expected: &SealedStateGuard,
        now_unix_s: Option<u64>,
        revocations: Option<&RevocationStore>,
    ) -> Result<(Self, SealedStateGuard), CoreError> {
        let (session, next_guard) = Self::import_sealed(cfg, storage_key, blob, expected)?;
        if !session.is_delegation_valid(now_unix_s, revocations) {
            return Err(CoreError::SealedStateRejected(
                "session delegation expired or revoked",
            ));
        }
        Ok((session, next_guard))
    }
}

/// Convenience helper for live callers creating a fresh PQ session with random X-Wing/ML-KEM keys.
pub fn random_xwing_encap(
    pk: &[u8; XWING_PUB_LEN],
    rng: &mut dyn EntropySource,
) -> Option<([u8; XWING_CT_LEN], Zeroizing<[u8; 32]>)> {
    xwing_encaps(pk, rng)
}

/// Convenience helper for live callers creating a fresh ML-KEM-1024 encapsulation.
pub fn random_mlkem1024_encap(
    pk: &[u8; MLKEM1024_PUB_LEN],
    rng: &mut dyn EntropySource,
) -> Option<([u8; MLKEM1024_CT_LEN], Zeroizing<[u8; 32]>)> {
    mlkem1024_encaps(pk, rng)
}
