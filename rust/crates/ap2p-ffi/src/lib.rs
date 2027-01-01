//! UniFFI bindings for `ap2p-core` powering `ap2p-swift`, `ap2p-py`, and `ap2p-kt`.
//!
//! 100% safe handwritten Rust, explicit `dispose()` zeroization, and
//! `<redacted>` string formatting across every secret-bearing object.

use std::fmt;
use std::sync::{Arc, Mutex};

use ap2p_core::blob::{
    canonical_manifest_cid as core_canonical_manifest_cid,
    cidv1_from_base32 as core_cidv1_from_base32, cidv1_raw_from_bytes as core_cidv1_raw_from_bytes,
    cidv1_to_base32 as core_cidv1_to_base32, cidv1_verify_bytes as core_cidv1_verify_bytes,
    decode_ap2f_frame as core_decode_ap2f_frame, decode_merkle_proof, decrypt_chunk,
    encode_ap2f_frame as core_encode_ap2f_frame, encode_merkle_proof, encrypt_chunk, merkle_proof,
    merkle_root, pack_encrypted_blob_to_car as core_pack_encrypted_blob_to_car,
    unpack_and_decrypt_car as core_unpack_and_decrypt_car,
    validate_blob_descriptor_json as core_validate_blob_descriptor_json,
    validate_blob_url as core_validate_blob_url,
    verify_blob_plaintext as core_verify_blob_plaintext, verify_merkle_proof, Ap2fFrame, Ap2fKind,
    BlobDescriptor, BlobKey, BLOB_COMBINED_KEY_LEN, CIDV1_RAW_LEN,
};
use ap2p_core::chunking::{
    chunk_id, split_into_chunks, ChunkEncoding, ChunkMessage, ChunkReassembler, ChunkResult,
    DropReason,
};
use ap2p_core::config::{IpPrivacy, MailboxRotation, NamespaceConfig, RoomLimits};
use ap2p_core::derivations::{
    derive_mailbox_key, derive_mailbox_room_id, derive_pubsub_topic, derive_room_id,
    derive_sig_key, is_valid_peer_id, mailbox_bucket_for_write, mailbox_buckets_for_read, to_hex,
    RoomSecret,
};
use ap2p_core::envelope::{open_control, open_mailbox_blob, seal_mailbox_blob, JsonEnvelope};
use ap2p_core::identity::{
    delegation_cert_hash, encode_invite_fragment, encode_multi_invite_fragment, fingerprint,
    pairing_safety_number, parse_invite_fragment, parse_multi_invite_fragment,
    scrubbed_url_without_fragment, verify_bundle_identity, verify_delegation_cert,
    verify_identity_assertion, verify_identity_assertion_at, verify_revocation_tombstone,
    BundleIdentity, DelegationCert, DeviceLinkRequest, HybridIdentity, IdentityAssertion,
    RevocationStore, RevocationTombstone, EMOJI64,
};
use ap2p_core::ip_privacy::{
    allows_direct_in_mesh, sanitize_and_validate_sdp, scrub_ice_candidate,
};
use ap2p_core::media::{
    decode_sframe_header, encode_sframe_header, format_u64_hex, make_sframe_kid, parse_u64_hex,
    split_sframe_kid, MediaEpochKey, SFrameReceiver, SFrameSender,
};
use ap2p_core::padding::{pad, padded_length, unpad};
use ap2p_core::pq::{
    mlkem1024_decaps, mlkem1024_public, xwing_decaps, xwing_public, EntropySource,
    MLKEM1024_CT_LEN, MLKEM1024_SEED_LEN, X25519_LEN, XWING_CT_LEN, XWING_PUB_LEN, XWING_SEED_LEN,
};
use ap2p_core::replay::ReplayWindow;
use ap2p_core::room::{RoomCommand, RoomEngine, RoomInput};
use ap2p_core::sealed_state::SealedStateGuard;
use ap2p_core::sender_key::{
    unwrap_skey, EphemeralRoomKem, InboundSenderKey, OutboundSenderKey, SkeyMessage,
};
use ap2p_core::session::{
    BeginSeeds, OpenOutcome, PrivateBundle, PublicBundle, Session, TurnSeeds,
};
use ap2p_core::MailboxEngine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

uniffi::setup_scaffolding!("ap2p_ffi");

#[derive(Debug, uniffi::Error)]
pub enum FfiError {
    InvalidArgument { msg: String },
    Crypto { msg: String },
    PeerNotFound { peer_id: String },
    Disposed,
}

impl fmt::Display for FfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FfiError::InvalidArgument { msg } => write!(f, "invalid argument: {msg}"),
            FfiError::Crypto { msg } => write!(f, "crypto error: {msg}"),
            FfiError::PeerNotFound { peer_id } => write!(f, "peer not found: {peer_id}"),
            FfiError::Disposed => write!(f, "handle disposed"),
        }
    }
}

impl std::error::Error for FfiError {}

fn inv(msg: impl fmt::Display) -> FfiError {
    FfiError::InvalidArgument {
        msg: msg.to_string(),
    }
}

fn crypto_err(msg: impl fmt::Display) -> FfiError {
    FfiError::Crypto {
        msg: msg.to_string(),
    }
}

fn exact<const N: usize>(slice: &[u8], label: &str) -> Result<[u8; N], FfiError> {
    slice
        .try_into()
        .map_err(|_| inv(format!("{label} must be exactly {N} bytes")))
}

struct OsRng;

impl EntropySource for OsRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::getrandom(dest).expect("OS CSPRNG failure");
    }
}

fn parse_rotation(mode: &str, lookback_days: u32) -> Result<MailboxRotation, FfiError> {
    match mode {
        "daily_utc" => Ok(MailboxRotation::DailyUtc { lookback_days }),
        "static" => Ok(MailboxRotation::Static),
        _ => Err(inv(format!("invalid mailbox rotation mode: {mode}"))),
    }
}

fn parse_chunk_encoding(enc: &str) -> Result<ChunkEncoding, FfiError> {
    match enc {
        "json" => Ok(ChunkEncoding::Json),
        "bin" => Ok(ChunkEncoding::Bin),
        _ => Err(inv(format!("invalid chunk encoding: {enc}"))),
    }
}

fn parse_ip_privacy(s: &str) -> Result<IpPrivacy, FfiError> {
    match s {
        "ws_only" => Ok(IpPrivacy::WsOnly),
        "turn_only" => Ok(IpPrivacy::TurnOnly),
        "trusted_direct" => Ok(IpPrivacy::TrustedDirect),
        "direct" => Ok(IpPrivacy::Direct),
        _ => Err(inv(format!("invalid ip_privacy mode: {s}"))),
    }
}

fn drop_reason_str(r: DropReason) -> &'static str {
    match r {
        DropReason::InvalidChunk => "invalid_chunk",
        DropReason::Conflict => "conflict",
        DropReason::ByteLimitExceeded => "byte_limit_exceeded",
        DropReason::ConcurrencyLimit => "concurrency_limit",
        DropReason::Expired => "expired",
    }
}

fn with_ref<T, R>(
    m: &Mutex<Option<T>>,
    f: impl FnOnce(&T) -> Result<R, FfiError>,
) -> Result<R, FfiError> {
    let g = m.lock().map_err(|_| crypto_err("mutex poisoned"))?;
    let inner = g.as_ref().ok_or(FfiError::Disposed)?;
    f(inner)
}

fn dispose_mutex<T>(m: &Mutex<Option<T>>) {
    m.lock().unwrap_or_else(|e| e.into_inner()).take();
}

fn is_disposed_mutex<T>(m: &Mutex<Option<T>>) -> bool {
    m.lock().unwrap_or_else(|e| e.into_inner()).is_none()
}

fn with_mut<T, R>(
    m: &Mutex<Option<T>>,
    f: impl FnOnce(&mut T) -> Result<R, FfiError>,
) -> Result<R, FfiError> {
    let mut g = m.lock().map_err(|_| crypto_err("mutex poisoned"))?;
    let inner = g.as_mut().ok_or(FfiError::Disposed)?;
    f(inner)
}

// ---------------------------------------------------------------------------
// NamespaceConfig & RoomSecret
// ---------------------------------------------------------------------------

#[derive(uniffi::Object)]
pub struct FfiNamespaceConfig {
    inner: Mutex<Option<NamespaceConfig>>,
}

#[uniffi::export]
impl FfiNamespaceConfig {
    #[uniffi::constructor]
    pub fn new(
        namespace: String,
        channel_label: Option<String>,
        storage_prefix: Option<String>,
    ) -> Result<Arc<Self>, FfiError> {
        let mut inner = NamespaceConfig::new(namespace).map_err(inv)?;
        if let Some(label) = channel_label {
            inner = inner.with_channel_label(label).map_err(inv)?;
        }
        if let Some(prefix) = storage_prefix {
            inner = inner.with_storage_prefix(prefix).map_err(inv)?;
        }
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(inner)),
        }))
    }

    pub fn namespace(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |c| Ok(c.namespace().to_string()))
    }

    pub fn channel_label(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |c| Ok(c.channel_label().to_string()))
    }

    pub fn storage_prefix(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |c| Ok(c.storage_prefix().to_string()))
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.inner)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

#[derive(uniffi::Object)]
pub struct FfiRoomSecret {
    inner: Mutex<Option<RoomSecret>>,
}

#[uniffi::export]
impl FfiRoomSecret {
    #[uniffi::constructor]
    pub fn generate() -> Result<Arc<Self>, FfiError> {
        let mut raw = vec![0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let secret = RoomSecret::from_bytes(raw.clone()).map_err(inv)?;
        raw.zeroize();
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(secret)),
        }))
    }

    #[uniffi::constructor]
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Arc<Self>, FfiError> {
        let mut b = bytes;
        let secret = RoomSecret::from_bytes(b.clone()).map_err(inv)?;
        b.zeroize();
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(secret)),
        }))
    }

    #[uniffi::constructor]
    pub fn from_b64url(s: String) -> Result<Arc<Self>, FfiError> {
        let secret = RoomSecret::from_b64url(&s).map_err(inv)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(secret)),
        }))
    }

    pub fn to_b64url(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |s| Ok(s.to_b64url().to_string()))
    }

    pub fn as_bytes(&self) -> Result<Vec<u8>, FfiError> {
        with_ref(&self.inner, |s| Ok(s.as_bytes().to_vec()))
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.inner)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

#[uniffi::export]
pub fn ffi_generate_peer_id() -> String {
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    to_hex(&raw)
}

#[uniffi::export]
pub fn ffi_is_valid_peer_id(peer_id: String) -> bool {
    is_valid_peer_id(&peer_id)
}

// ---------------------------------------------------------------------------
// Padding & Derivations
// ---------------------------------------------------------------------------

#[uniffi::export]
pub fn ffi_pad(data: Vec<u8>) -> Vec<u8> {
    pad(&data)
}

#[uniffi::export]
pub fn ffi_unpad(buf: Vec<u8>) -> Option<Vec<u8>> {
    unpad(&buf)
}

#[uniffi::export]
pub fn ffi_padded_length(input_len: u64) -> Option<u64> {
    padded_length(input_len as usize).map(|n| n as u64)
}

#[uniffi::export]
pub fn ffi_derive_room_id(
    secret: Arc<FfiRoomSecret>,
    cfg: Arc<FfiNamespaceConfig>,
) -> Result<String, FfiError> {
    with_ref(&cfg.inner, |c| {
        with_ref(&secret.inner, |s| Ok(derive_room_id(s, c)))
    })
}

#[uniffi::export]
pub fn ffi_derive_sig_key(
    secret: Arc<FfiRoomSecret>,
    cfg: Arc<FfiNamespaceConfig>,
    peer_id: String,
) -> Result<Vec<u8>, FfiError> {
    with_ref(&cfg.inner, |c| {
        with_ref(&secret.inner, |s| {
            let k = derive_sig_key(s, c, &peer_id).map_err(inv)?;
            Ok(k.to_vec())
        })
    })
}

#[uniffi::export]
pub fn ffi_derive_pubsub_topic(
    secret: Arc<FfiRoomSecret>,
    cfg: Arc<FfiNamespaceConfig>,
) -> Result<String, FfiError> {
    with_ref(&cfg.inner, |c| {
        with_ref(&secret.inner, |s| Ok(derive_pubsub_topic(s, c)))
    })
}

#[uniffi::export]
pub fn ffi_derive_mailbox_room_id(
    secret: Arc<FfiRoomSecret>,
    cfg: Arc<FfiNamespaceConfig>,
    bucket: String,
) -> Result<String, FfiError> {
    with_ref(&cfg.inner, |c| {
        with_ref(&secret.inner, |s| Ok(derive_mailbox_room_id(s, c, &bucket)))
    })
}

#[uniffi::export]
pub fn ffi_derive_mailbox_key(
    secret: Arc<FfiRoomSecret>,
    cfg: Arc<FfiNamespaceConfig>,
    bucket: String,
) -> Result<Vec<u8>, FfiError> {
    with_ref(&cfg.inner, |c| {
        with_ref(&secret.inner, |s| {
            Ok(derive_mailbox_key(s, c, &bucket).to_vec())
        })
    })
}

#[uniffi::export]
pub fn ffi_mailbox_bucket_for_write(
    unix_epoch_s: u64,
    mode: String,
    lookback_days: u32,
) -> Result<String, FfiError> {
    let rot = parse_rotation(&mode, lookback_days)?;
    Ok(mailbox_bucket_for_write(unix_epoch_s, rot))
}

#[uniffi::export]
pub fn ffi_mailbox_buckets_for_read_json(
    unix_epoch_s: u64,
    mode: String,
    lookback_days: u32,
) -> Result<String, FfiError> {
    let rot = parse_rotation(&mode, lookback_days)?;
    serde_json::to_string(&mailbox_buckets_for_read(unix_epoch_s, rot)).map_err(crypto_err)
}

// ---------------------------------------------------------------------------
// Envelopes & Control Replay
// ---------------------------------------------------------------------------

#[derive(uniffi::Object)]
pub struct FfiReplayWindow {
    inner: Mutex<Option<ReplayWindow>>,
}

#[uniffi::export]
impl FfiReplayWindow {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Some(ReplayWindow::new())),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_control(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        room_id: String,
        from: String,
        to: String,
        k_sig: Vec<u8>,
        envelope_json: String,
        max_json_depth: u32,
    ) -> Result<Option<String>, FfiError> {
        let k: [u8; 32] = exact(&k_sig, "k_sig")?;
        let Some(env) = JsonEnvelope::from_json_str(&envelope_json) else {
            return Ok(None);
        };
        with_ref(&cfg.inner, |c| {
            with_mut(&self.inner, |rw| {
                let res = open_control(
                    c,
                    &room_id,
                    &from,
                    &to,
                    &k,
                    &env,
                    rw,
                    max_json_depth as usize,
                );
                Ok(res.map(|v| serde_json::to_string(&v).unwrap_or_default()))
            })
        })
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.inner)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

#[uniffi::export]
pub fn ffi_seal_mailbox_blob(
    cfg: Arc<FfiNamespaceConfig>,
    mailbox_room_id: String,
    k_mbx: Vec<u8>,
    random_iv: Vec<u8>,
    inner_json: String,
) -> Result<Vec<u8>, FfiError> {
    let k: [u8; 32] = exact(&k_mbx, "k_mbx")?;
    let iv: [u8; 12] = exact(&random_iv, "random_iv")?;
    with_ref(&cfg.inner, |c| {
        seal_mailbox_blob(c, &mailbox_room_id, &k, &iv, &inner_json).map_err(crypto_err)
    })
}

#[uniffi::export]
pub fn ffi_open_mailbox_blob(
    cfg: Arc<FfiNamespaceConfig>,
    mailbox_room_id: String,
    k_mbx: Vec<u8>,
    blob: Vec<u8>,
    max_json_depth: u32,
) -> Result<Option<String>, FfiError> {
    let k: [u8; 32] = exact(&k_mbx, "k_mbx")?;
    with_ref(&cfg.inner, |c| {
        Ok(
            open_mailbox_blob(c, &mailbox_room_id, &k, &blob, max_json_depth as usize)
                .map(|v| serde_json::to_string(&v).unwrap_or_default()),
        )
    })
}

// ---------------------------------------------------------------------------
// PQ Primitives & Sender Keys
// ---------------------------------------------------------------------------

#[uniffi::export]
pub fn ffi_xwing_public(seed: Vec<u8>) -> Result<Vec<u8>, FfiError> {
    let s: [u8; XWING_SEED_LEN] = exact(&seed, "xwing seed")?;
    Ok(xwing_public(&s).to_vec())
}

#[uniffi::export]
pub fn ffi_xwing_decaps(seed: Vec<u8>, ct: Vec<u8>) -> Result<Option<Vec<u8>>, FfiError> {
    let s: [u8; XWING_SEED_LEN] = exact(&seed, "xwing seed")?;
    let c: [u8; XWING_CT_LEN] = exact(&ct, "xwing ct")?;
    Ok(xwing_decaps(&s, &c).map(|ss| ss.to_vec()))
}

#[uniffi::export]
pub fn ffi_mlkem1024_public(seed: Vec<u8>) -> Result<Vec<u8>, FfiError> {
    let s: [u8; MLKEM1024_SEED_LEN] = exact(&seed, "mlkem1024 seed")?;
    Ok(mlkem1024_public(&s).to_vec())
}

#[uniffi::export]
pub fn ffi_mlkem1024_decaps(seed: Vec<u8>, ct: Vec<u8>) -> Result<Option<Vec<u8>>, FfiError> {
    let s: [u8; MLKEM1024_SEED_LEN] = exact(&seed, "mlkem1024 seed")?;
    let c: [u8; MLKEM1024_CT_LEN] = exact(&ct, "mlkem1024 ct")?;
    Ok(mlkem1024_decaps(&s, &c).map(|ss| ss.to_vec()))
}

#[derive(uniffi::Object)]
pub struct FfiEphemeralRoomKem {
    inner: Mutex<Option<EphemeralRoomKem>>,
}

#[uniffi::export]
impl FfiEphemeralRoomKem {
    #[uniffi::constructor]
    pub fn generate() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Some(EphemeralRoomKem::generate(&mut OsRng))),
        })
    }

    #[uniffi::constructor]
    pub fn from_seed(seed: Vec<u8>) -> Result<Arc<Self>, FfiError> {
        let s: [u8; 32] = exact(&seed, "kem seed")?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(EphemeralRoomKem::from_seed(s))),
        }))
    }

    pub fn public_bytes(&self) -> Result<Vec<u8>, FfiError> {
        with_ref(&self.inner, |k| Ok(k.public_bytes().to_vec()))
    }

    pub fn public_b64url(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |k| Ok(k.public_b64url()))
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.inner)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

#[derive(uniffi::Object)]
pub struct FfiOutboundSenderKey {
    inner: Mutex<Option<OutboundSenderKey>>,
}

#[uniffi::export]
impl FfiOutboundSenderKey {
    #[uniffi::constructor]
    pub fn from_parts(
        epoch: Vec<u8>,
        ck: Vec<u8>,
        ssk: Vec<u8>,
        created_at_ms: u64,
    ) -> Result<Arc<Self>, FfiError> {
        let ep: [u8; 4] = exact(&epoch, "epoch")?;
        let c: [u8; 32] = exact(&ck, "ck")?;
        let s: [u8; 32] = exact(&ssk, "ssk")?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(OutboundSenderKey::from_parts(ep, c, s, created_at_ms))),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn wrap_for_peer_with_seed(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        room_id: String,
        from: String,
        to: String,
        their_rk: Vec<u8>,
        encap_seed: Vec<u8>,
        wrap_iv: Vec<u8>,
    ) -> Result<String, FfiError> {
        let rk: [u8; XWING_PUB_LEN] = exact(&their_rk, "their_rk")?;
        let es: [u8; 64] = exact(&encap_seed, "encap_seed")?;
        let iv: [u8; 12] = exact(&wrap_iv, "wrap_iv")?;
        with_ref(&cfg.inner, |c| {
            with_ref(&self.inner, |out| {
                let msg = out
                    .wrap_for_peer_with_seed(c, &room_id, &from, &to, &rk, &es, &iv)
                    .map_err(crypto_err)?;
                serde_json::to_string(&msg).map_err(crypto_err)
            })
        })
    }

    pub fn seal_data_json(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        room_id: String,
        from: String,
        inner_json: String,
    ) -> Result<String, FfiError> {
        with_ref(&cfg.inner, |c| {
            with_mut(&self.inner, |out| {
                let env = out
                    .seal_data_json(c, &room_id, &from, &inner_json)
                    .map_err(crypto_err)?;
                Ok(env.to_json_string())
            })
        })
    }

    pub fn seal_data_binary(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        room_id: String,
        from: String,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, FfiError> {
        with_ref(&cfg.inner, |c| {
            with_mut(&self.inner, |out| {
                out.seal_data_binary(c, &room_id, &from, &payload)
                    .map_err(crypto_err)
            })
        })
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.inner)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

#[derive(uniffi::Object)]
pub struct FfiInboundSenderKey {
    inner: Mutex<Option<InboundSenderKey>>,
}

#[uniffi::export]
impl FfiInboundSenderKey {
    #[uniffi::constructor]
    pub fn unwrap_skey(
        cfg: Arc<FfiNamespaceConfig>,
        room_id: String,
        from: String,
        to: String,
        our_kem: Arc<FfiEphemeralRoomKem>,
        skey_json: String,
    ) -> Result<Arc<Self>, FfiError> {
        let msg: SkeyMessage = serde_json::from_str(&skey_json).map_err(inv)?;
        let inner = with_ref(&cfg.inner, |c| {
            with_ref(&our_kem.inner, |kem| {
                unwrap_skey(c, &room_id, &from, &to, kem, &msg)
                    .ok_or_else(|| crypto_err("failed to unwrap skey"))
            })
        })?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(inner)),
        }))
    }

    pub fn epoch(&self) -> Result<Vec<u8>, FfiError> {
        with_ref(&self.inner, |inn| Ok(inn.epoch().to_vec()))
    }

    pub fn open_data_json(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        room_id: String,
        from: String,
        envelope_json: String,
    ) -> Result<Option<Vec<u8>>, FfiError> {
        let Some(env) = JsonEnvelope::from_json_str(&envelope_json) else {
            return Ok(None);
        };
        with_ref(&cfg.inner, |c| {
            with_mut(&self.inner, |inn| {
                Ok(inn
                    .open_data_json(c, &room_id, &from, &env)
                    .map(|v| v.to_vec()))
            })
        })
    }

    pub fn open_data_binary(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        room_id: String,
        from: String,
        frame: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, FfiError> {
        with_ref(&cfg.inner, |c| {
            with_mut(&self.inner, |inn| {
                Ok(inn
                    .open_data_binary(c, &room_id, &from, &frame)
                    .map(|v| v.to_vec()))
            })
        })
    }

    pub fn install_update_json(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        room_id: String,
        from: String,
        to: String,
        our_kem: Arc<FfiEphemeralRoomKem>,
        skey_json: String,
    ) -> Result<bool, FfiError> {
        let Ok(msg) = serde_json::from_str::<SkeyMessage>(&skey_json) else {
            return Ok(false);
        };
        let maybe_incoming = with_ref(&cfg.inner, |c| {
            with_ref(&our_kem.inner, |kem| {
                Ok(unwrap_skey(c, &room_id, &from, &to, kem, &msg))
            })
        })?;
        let Some(incoming) = maybe_incoming else {
            return Ok(false);
        };
        with_mut(&self.inner, |inn| Ok(inn.install_update(incoming)))
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.inner)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

// ---------------------------------------------------------------------------
// Chunking
// ---------------------------------------------------------------------------

#[uniffi::export]
pub fn ffi_chunk_id(enc: String, n: u32, payload: Vec<u8>) -> Result<String, FfiError> {
    Ok(chunk_id(parse_chunk_encoding(&enc)?, n, &payload))
}

#[uniffi::export]
pub fn ffi_split_into_chunks_json(
    enc: String,
    payload: Vec<u8>,
    slice_size: u64,
) -> Result<String, FfiError> {
    let chunks = split_into_chunks(parse_chunk_encoding(&enc)?, &payload, slice_size as usize);
    serde_json::to_string(&chunks).map_err(crypto_err)
}

#[derive(uniffi::Object)]
pub struct FfiChunkReassembler {
    inner: Mutex<Option<ChunkReassembler>>,
}

#[uniffi::export]
impl FfiChunkReassembler {
    #[uniffi::constructor]
    pub fn new(max_concurrent: u64, max_bytes: u64, max_age_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Some(ChunkReassembler::new(
                max_concurrent as usize,
                max_bytes as usize,
                max_age_ms,
            ))),
        })
    }

    pub fn push_json(&self, now_ms: u64, chunk_json: String) -> Result<String, FfiError> {
        let msg: ChunkMessage = serde_json::from_str(&chunk_json).map_err(inv)?;
        with_mut(&self.inner, |re| {
            let out = match re.push(now_ms, &msg) {
                ChunkResult::Pending => json!({ "status": "pending" }),
                ChunkResult::DuplicateIgnored => json!({ "status": "duplicate" }),
                ChunkResult::Complete { id, enc, payload } => json!({
                    "status": "complete",
                    "id": id,
                    "enc": enc.as_str(),
                    "payload_b64": STANDARD.encode(payload),
                }),
                ChunkResult::Dropped { id, reason } => json!({
                    "status": "dropped",
                    "id": id,
                    "reason": drop_reason_str(reason),
                }),
            };
            serde_json::to_string(&out).map_err(crypto_err)
        })
    }

    pub fn expire_json(&self, now_ms: u64) -> Result<String, FfiError> {
        with_mut(&self.inner, |re| {
            let dropped: Vec<Value> = re
                .expire(now_ms)
                .into_iter()
                .map(|(id, r)| json!({ "id": id, "reason": drop_reason_str(r) }))
                .collect();
            serde_json::to_string(&dropped).map_err(crypto_err)
        })
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }
}

// ---------------------------------------------------------------------------
// IP Privacy Firewall
// ---------------------------------------------------------------------------

#[uniffi::export]
pub fn ffi_scrub_ice_candidate(candidate: String, allow_direct: bool) -> Option<String> {
    scrub_ice_candidate(&candidate, allow_direct)
}

#[uniffi::export]
pub fn ffi_sanitize_and_validate_sdp(sdp: String, allow_direct: bool) -> Option<String> {
    sanitize_and_validate_sdp(&sdp, allow_direct)
}

#[uniffi::export]
pub fn ffi_allows_direct_in_mesh(
    a: String,
    b: String,
    verified_members_json: String,
    max_direct_peers: Option<u32>,
) -> Result<bool, FfiError> {
    let members: Vec<String> = serde_json::from_str(&verified_members_json).map_err(inv)?;
    Ok(allows_direct_in_mesh(
        &a,
        &b,
        &members,
        max_direct_peers.map(|n| n as usize),
    ))
}

// ---------------------------------------------------------------------------
// Hybrid Identity & Invites
// ---------------------------------------------------------------------------

#[uniffi::export]
pub fn ffi_emoji64_json() -> String {
    serde_json::to_string(&EMOJI64.to_vec()).expect("emoji64 json")
}

#[derive(uniffi::Object)]
pub struct FfiHybridIdentity {
    inner: Mutex<Option<HybridIdentity>>,
}

#[uniffi::export]
impl FfiHybridIdentity {
    #[uniffi::constructor]
    pub fn generate(cfg: Arc<FfiNamespaceConfig>) -> Result<Arc<Self>, FfiError> {
        let id = with_ref(&cfg.inner, |c| Ok(HybridIdentity::generate(&mut OsRng, c)))?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(id)),
        }))
    }

    #[uniffi::constructor]
    pub fn from_seed(seed: Vec<u8>, cfg: Arc<FfiNamespaceConfig>) -> Result<Arc<Self>, FfiError> {
        let s: [u8; 32] = exact(&seed, "identity seed")?;
        let id = with_ref(&cfg.inner, |c| Ok(HybridIdentity::from_seed(&s, c)))?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(id)),
        }))
    }

    #[uniffi::constructor]
    pub fn from_seed_b64url(
        seed_b64url: String,
        cfg: Arc<FfiNamespaceConfig>,
    ) -> Result<Arc<Self>, FfiError> {
        let id = with_ref(&cfg.inner, |c| {
            HybridIdentity::from_seed_b64url(&seed_b64url, c).map_err(inv)
        })?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(id)),
        }))
    }

    #[uniffi::constructor]
    pub fn from_key_seeds(ed_seed: Vec<u8>, mldsa_seed: Vec<u8>) -> Result<Arc<Self>, FfiError> {
        let ed_seed = Zeroizing::new(ed_seed);
        let mldsa_seed = Zeroizing::new(mldsa_seed);
        let ed: Zeroizing<[u8; 32]> = Zeroizing::new(exact(&ed_seed, "ed25519 seed")?);
        let ml: Zeroizing<[u8; 32]> = Zeroizing::new(exact(&mldsa_seed, "mldsa65 seed")?);
        let id = HybridIdentity::from_key_seeds(&ed, &ml).map_err(inv)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(id)),
        }))
    }

    #[uniffi::constructor]
    pub fn from_key_seeds_b64url(
        ed_seed_b64url: String,
        mldsa_seed_b64url: String,
    ) -> Result<Arc<Self>, FfiError> {
        let id = HybridIdentity::from_key_seeds_b64url(&ed_seed_b64url, &mldsa_seed_b64url)
            .map_err(inv)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(id)),
        }))
    }

    pub fn ed_pub(&self) -> Result<Vec<u8>, FfiError> {
        with_ref(&self.inner, |id| Ok(id.ed_pub().to_vec()))
    }

    pub fn mldsa_pub(&self) -> Result<Vec<u8>, FfiError> {
        with_ref(&self.inner, |id| Ok(id.mldsa_pub().to_vec()))
    }

    pub fn fingerprint_json(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |id| {
            serde_json::to_string(&id.fingerprint()).map_err(crypto_err)
        })
    }

    pub fn assert_for_room(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        room_id: String,
        peer_id: String,
        rk_b64url: String,
    ) -> Result<String, FfiError> {
        let rk_bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(&rk_b64url).map_err(inv)?);
        let rk: [u8; XWING_PUB_LEN] = exact(&rk_bytes, "rk_b64url")?;
        with_ref(&cfg.inner, |c| {
            with_ref(&self.inner, |id| {
                let a = id
                    .assert_for_room(c, &room_id, &peer_id, &rk, &mut OsRng)
                    .map_err(crypto_err)?;
                serde_json::to_string(&a).map_err(crypto_err)
            })
        })
    }

    pub fn assert_for_room_deterministic(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        room_id: String,
        peer_id: String,
        rk_b64url: String,
        mldsa_sign_seed: Vec<u8>,
    ) -> Result<String, FfiError> {
        let rk_bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(&rk_b64url).map_err(inv)?);
        let rk: [u8; XWING_PUB_LEN] = exact(&rk_bytes, "rk_b64url")?;
        let ss: [u8; 32] = exact(&mldsa_sign_seed, "mldsa_sign_seed")?;
        with_ref(&cfg.inner, |c| {
            with_ref(&self.inner, |id| {
                let a = id
                    .assert_for_room_deterministic(c, &room_id, &peer_id, &rk, &ss)
                    .map_err(crypto_err)?;
                serde_json::to_string(&a).map_err(crypto_err)
            })
        })
    }

    pub fn sign_bundle(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        kx: Vec<u8>,
        xw: Vec<u8>,
        mk: Vec<u8>,
    ) -> Result<String, FfiError> {
        let k: [u8; 32] = exact(&kx, "kx")?;
        let x: [u8; 1216] = exact(&xw, "xw")?;
        let m: [u8; 1568] = exact(&mk, "mk")?;
        with_ref(&cfg.inner, |c| {
            with_ref(&self.inner, |id| {
                let bid = id
                    .sign_bundle(c, &k, &x, &m, &mut OsRng)
                    .map_err(crypto_err)?;
                serde_json::to_string(&bid).map_err(crypto_err)
            })
        })
    }

    pub fn with_delegation_json(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        cert_json: String,
    ) -> Result<Arc<Self>, FfiError> {
        let cert: DelegationCert = serde_json::from_str(&cert_json).map_err(inv)?;
        let out = with_ref(&cfg.inner, |c| {
            with_ref(&self.inner, |id| {
                id.clone().with_delegation(c, cert).map_err(inv)
            })
        })?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(out)),
        }))
    }

    pub fn delegation_json(&self) -> Result<Option<String>, FfiError> {
        with_ref(&self.inner, |id| {
            Ok(id.delegation().and_then(|c| serde_json::to_string(c).ok()))
        })
    }

    pub fn effective_fingerprint_json(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |id| {
            serde_json::to_string(&id.effective_fingerprint()).map_err(crypto_err)
        })
    }

    pub fn create_device_link_request_json(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        device_label: String,
    ) -> Result<String, FfiError> {
        with_ref(&cfg.inner, |c| {
            with_ref(&self.inner, |id| {
                let req = id
                    .create_device_link_request(c, &device_label, &mut OsRng)
                    .map_err(inv)?;
                serde_json::to_string(&req).map_err(crypto_err)
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_delegation_cert_json(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        req_json: String,
        serial: u64,
        issued_at: u64,
        expires_at: u64,
        capabilities: u32,
    ) -> Result<String, FfiError> {
        let req: DeviceLinkRequest = serde_json::from_str(&req_json).map_err(inv)?;
        with_ref(&cfg.inner, |c| {
            with_ref(&self.inner, |id| {
                let cert = id
                    .issue_delegation_cert(c, &req, serial, issued_at, expires_at, capabilities, &mut OsRng)
                    .map_err(inv)?;
                serde_json::to_string(&cert).map_err(crypto_err)
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_revocation_tombstone_json(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        rev_seq: u64,
        issued_at: u64,
        revoked_device_hex: Option<String>,
        revoked_serial: Option<u64>,
        min_valid_serial: u64,
    ) -> Result<String, FfiError> {
        with_ref(&cfg.inner, |c| {
            with_ref(&self.inner, |id| {
                let tomb = id
                    .issue_revocation_tombstone(
                        c,
                        rev_seq,
                        issued_at,
                        revoked_device_hex,
                        revoked_serial,
                        min_valid_serial,
                        &mut OsRng,
                    )
                    .map_err(inv)?;
                serde_json::to_string(&tomb).map_err(crypto_err)
            })
        })
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.inner)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

#[derive(uniffi::Object)]
pub struct FfiRevocationStore {
    inner: Mutex<Option<RevocationStore>>,
}

#[uniffi::export]
impl FfiRevocationStore {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Some(RevocationStore::new())),
        })
    }

    #[uniffi::constructor]
    pub fn from_json(cfg: Arc<FfiNamespaceConfig>, store_json: String) -> Result<Arc<Self>, FfiError> {
        let store = with_ref(&cfg.inner, |c| {
            RevocationStore::from_json(c, &store_json).map_err(inv)
        })?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(store)),
        }))
    }

    pub fn to_json(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |s| s.to_json().map_err(crypto_err))
    }

    pub fn pin_root(&self, root_fp_hex: String) -> Result<(), FfiError> {
        with_mut(&self.inner, |s| s.pin_root(&root_fp_hex).map_err(inv))
    }

    pub fn unpin_root(&self, root_fp_hex: String) -> Result<(), FfiError> {
        with_mut(&self.inner, |s| {
            s.unpin_root(&root_fp_hex);
            Ok(())
        })
    }

    pub fn is_pinned(&self, root_fp_hex: String) -> Result<bool, FfiError> {
        with_ref(&self.inner, |s| Ok(s.is_pinned(&root_fp_hex)))
    }

    pub fn ingest_json(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        tombstone_json: String,
    ) -> Result<bool, FfiError> {
        let tomb: RevocationTombstone = serde_json::from_str(&tombstone_json).map_err(inv)?;
        with_ref(&cfg.inner, |c| {
            with_mut(&self.inner, |s| s.ingest(c, &tomb).map_err(inv))
        })
    }

    pub fn ingest_tracked_json(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        tombstone_json: String,
    ) -> Result<bool, FfiError> {
        let tomb: RevocationTombstone = serde_json::from_str(&tombstone_json).map_err(inv)?;
        with_ref(&cfg.inner, |c| {
            with_mut(&self.inner, |s| s.ingest_tracked(c, &tomb).map_err(inv))
        })
    }

    pub fn observe_root(&self, root_fp_hex: String) -> Result<(), FfiError> {
        with_mut(&self.inner, |s| s.observe_root(&root_fp_hex).map_err(inv))
    }

    pub fn is_cert_revoked_json(
        &self,
        cfg: Arc<FfiNamespaceConfig>,
        cert_json: String,
    ) -> Result<bool, FfiError> {
        let cert: DelegationCert = serde_json::from_str(&cert_json).map_err(inv)?;
        with_ref(&cfg.inner, |c| {
            with_ref(&self.inner, |s| Ok(s.is_cert_revoked(c, &cert)))
        })
    }

    pub fn generation(&self) -> Result<u64, FfiError> {
        with_ref(&self.inner, |s| Ok(s.generation()))
    }

    pub fn min_valid_serial(&self, root_fp_hex: String) -> Result<u64, FfiError> {
        with_ref(&self.inner, |s| Ok(s.min_valid_serial(&root_fp_hex)))
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.inner)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

#[uniffi::export]
pub fn ffi_pairing_safety_number_json(
    cfg: Arc<FfiNamespaceConfig>,
    root_ed_pub: Vec<u8>,
    root_mldsa_pub: Vec<u8>,
    req_json: String,
) -> Result<String, FfiError> {
    let re: [u8; 32] = exact(&root_ed_pub, "root_ed_pub")?;
    let rm: [u8; 1952] = exact(&root_mldsa_pub, "root_mldsa_pub")?;
    let req: DeviceLinkRequest = serde_json::from_str(&req_json).map_err(inv)?;
    with_ref(&cfg.inner, |c| {
        let sn = pairing_safety_number(c, &re, &rm, &req).map_err(inv)?;
        serde_json::to_string(&sn).map_err(crypto_err)
    })
}

#[uniffi::export]
pub fn ffi_delegation_cert_hash_b64(
    cfg: Arc<FfiNamespaceConfig>,
    cert_json: String,
) -> Result<Option<String>, FfiError> {
    let Ok(cert) = serde_json::from_str::<DelegationCert>(&cert_json) else {
        return Ok(None);
    };
    with_ref(&cfg.inner, |c| {
        Ok(delegation_cert_hash(c, &cert).map(|h| STANDARD.encode(h)))
    })
}

#[uniffi::export]
pub fn ffi_verify_delegation_cert_json(
    cfg: Arc<FfiNamespaceConfig>,
    cert_json: String,
    required_cap: u32,
    now_unix_s: Option<u64>,
    revocations: Option<Arc<FfiRevocationStore>>,
) -> Result<Option<String>, FfiError> {
    let Ok(cert) = serde_json::from_str::<DelegationCert>(&cert_json) else {
        return Ok(None);
    };
    with_ref(&cfg.inner, |c| match revocations {
        Some(store_arc) => with_ref(&store_arc.inner, |s| {
            Ok(
                verify_delegation_cert(c, &cert, required_cap, now_unix_s, Some(s))
                    .and_then(|(info, _, _, _, _, _)| serde_json::to_string(&info).ok()),
            )
        }),
        None => Ok(
            verify_delegation_cert(c, &cert, required_cap, now_unix_s, None)
                .and_then(|(info, _, _, _, _, _)| serde_json::to_string(&info).ok()),
        ),
    })
}

#[uniffi::export]
pub fn ffi_verify_revocation_tombstone_json(
    cfg: Arc<FfiNamespaceConfig>,
    tombstone_json: String,
) -> Result<Option<String>, FfiError> {
    let Ok(tomb) = serde_json::from_str::<RevocationTombstone>(&tombstone_json) else {
        return Ok(None);
    };
    with_ref(&cfg.inner, |c| {
        Ok(verify_revocation_tombstone(c, &tomb).and_then(|fp| serde_json::to_string(&fp).ok()))
    })
}

#[uniffi::export]
pub fn ffi_verify_identity_assertion_at_json(
    cfg: Arc<FfiNamespaceConfig>,
    room_id: String,
    peer_id: String,
    rk_b64url: String,
    assertion_json: String,
    now_unix_s: Option<u64>,
    revocations: Option<Arc<FfiRevocationStore>>,
) -> Result<Option<String>, FfiError> {
    let Ok(rk_bytes) = URL_SAFE_NO_PAD.decode(&rk_b64url).map(Zeroizing::new) else {
        return Ok(None);
    };
    let Ok(rk): Result<[u8; XWING_PUB_LEN], _> = rk_bytes.as_slice().try_into() else {
        return Ok(None);
    };
    let Ok(a) = serde_json::from_str::<IdentityAssertion>(&assertion_json) else {
        return Ok(None);
    };
    with_ref(&cfg.inner, |c| match revocations {
        Some(store_arc) => with_ref(&store_arc.inner, |s| {
            Ok(
                verify_identity_assertion_at(c, &room_id, &peer_id, &rk, &a, now_unix_s, Some(s))
                    .and_then(|(_, _, fp, del)| {
                        serde_json::to_string(&json!({ "identity": fp, "delegation": del })).ok()
                    }),
            )
        }),
        None => Ok(
            verify_identity_assertion_at(c, &room_id, &peer_id, &rk, &a, now_unix_s, None).and_then(
                |(_, _, fp, del)| {
                    serde_json::to_string(&json!({ "identity": fp, "delegation": del })).ok()
                },
            ),
        ),
    })
}

#[uniffi::export]
pub fn ffi_verify_identity_assertion(
    cfg: Arc<FfiNamespaceConfig>,
    room_id: String,
    peer_id: String,
    rk_b64url: String,
    assertion_json: String,
) -> Result<Option<String>, FfiError> {
    let Ok(rk_bytes) = URL_SAFE_NO_PAD.decode(&rk_b64url).map(Zeroizing::new) else {
        return Ok(None);
    };
    let Ok(rk): Result<[u8; XWING_PUB_LEN], _> = rk_bytes.as_slice().try_into() else {
        return Ok(None);
    };
    let Ok(a) = serde_json::from_str::<IdentityAssertion>(&assertion_json) else {
        return Ok(None);
    };
    with_ref(&cfg.inner, |c| {
        Ok(verify_identity_assertion(c, &room_id, &peer_id, &rk, &a)
            .and_then(|fp| serde_json::to_string(&fp).ok()))
    })
}

#[uniffi::export]
pub fn ffi_verify_bundle_identity(
    cfg: Arc<FfiNamespaceConfig>,
    kx: Vec<u8>,
    xw: Vec<u8>,
    mk: Vec<u8>,
    bundle_id_json: String,
) -> Result<Option<String>, FfiError> {
    let k: [u8; 32] = exact(&kx, "kx")?;
    let x: [u8; 1216] = exact(&xw, "xw")?;
    let m: [u8; 1568] = exact(&mk, "mk")?;
    let Ok(bid) = serde_json::from_str::<BundleIdentity>(&bundle_id_json) else {
        return Ok(None);
    };
    with_ref(&cfg.inner, |c| {
        Ok(verify_bundle_identity(c, &k, &x, &m, &bid)
            .and_then(|(ed, ml)| serde_json::to_string(&fingerprint(&ed, &ml)).ok()))
    })
}

#[derive(uniffi::Object)]
pub struct FfiInviteData {
    secret: Mutex<Option<RoomSecret>>,
    endpoints: Vec<String>,
}

#[uniffi::export]
impl FfiInviteData {
    pub fn take_secret(&self) -> Result<Arc<FfiRoomSecret>, FfiError> {
        let mut guard = self.secret.lock().map_err(|_| FfiError::Disposed)?;
        let secret = guard.take().ok_or(FfiError::Disposed)?;
        Ok(Arc::new(FfiRoomSecret {
            inner: Mutex::new(Some(secret)),
        }))
    }

    pub fn endpoints(&self) -> Vec<String> {
        self.endpoints.clone()
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.secret);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.secret)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

#[uniffi::export]
pub fn ffi_encode_invite_fragment(
    secret: Arc<FfiRoomSecret>,
    param: Option<String>,
) -> Result<String, FfiError> {
    with_ref(&secret.inner, |s| {
        Ok(encode_invite_fragment(s, param.as_deref()).to_string())
    })
}

#[uniffi::export]
pub fn ffi_encode_multi_invite_fragment(
    secret: Arc<FfiRoomSecret>,
    endpoints: Vec<String>,
    param: Option<String>,
) -> Result<String, FfiError> {
    with_ref(&secret.inner, |s| {
        encode_multi_invite_fragment(s, &endpoints, param.as_deref())
            .map(|v| v.to_string())
            .map_err(inv)
    })
}

#[uniffi::export]
pub fn ffi_parse_invite_fragment(
    fragment: String,
    param: Option<String>,
) -> Option<Arc<FfiRoomSecret>> {
    parse_invite_fragment(&fragment, param.as_deref()).map(|s| {
        Arc::new(FfiRoomSecret {
            inner: Mutex::new(Some(s)),
        })
    })
}

#[uniffi::export]
pub fn ffi_parse_multi_invite_fragment(
    fragment: String,
    param: Option<String>,
) -> Option<Arc<FfiInviteData>> {
    parse_multi_invite_fragment(&fragment, param.as_deref()).map(|d| {
        Arc::new(FfiInviteData {
            secret: Mutex::new(Some(d.secret)),
            endpoints: d.endpoints,
        })
    })
}

#[uniffi::export]
pub fn ffi_scrubbed_url_without_fragment(url: String) -> String {
    scrubbed_url_without_fragment(&url).to_string()
}

// ---------------------------------------------------------------------------
// 1:1 Post-Quantum Sealed Sessions & Sealed State Persistence
// ---------------------------------------------------------------------------

#[derive(uniffi::Object)]
pub struct FfiPrivateBundle {
    inner: Mutex<Option<PrivateBundle>>,
}

#[uniffi::export]
impl FfiPrivateBundle {
    #[uniffi::constructor]
    pub fn generate() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Some(PrivateBundle::generate(&mut OsRng))),
        })
    }

    #[uniffi::constructor]
    pub fn from_seeds(kx: Vec<u8>, xw: Vec<u8>, mk: Vec<u8>) -> Result<Arc<Self>, FfiError> {
        let k: [u8; X25519_LEN] = exact(&kx, "kx")?;
        let x: [u8; XWING_SEED_LEN] = exact(&xw, "xw")?;
        let m: [u8; MLKEM1024_SEED_LEN] = exact(&mk, "mk")?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(PrivateBundle::from_seeds(k, x, m))),
        }))
    }

    pub fn public_bundle_json(&self, bundle_id_json: Option<String>) -> Result<String, FfiError> {
        let bid = match bundle_id_json {
            Some(s) => Some(serde_json::from_str::<BundleIdentity>(&s).map_err(inv)?),
            None => None,
        };
        with_ref(&self.inner, |b| {
            serde_json::to_string(&b.public_bundle(bid)).map_err(crypto_err)
        })
    }

    pub fn public_bundle_b64url(&self, bundle_id_json: Option<String>) -> Result<String, FfiError> {
        let bid = match bundle_id_json {
            Some(s) => Some(serde_json::from_str::<BundleIdentity>(&s).map_err(inv)?),
            None => None,
        };
        with_ref(&self.inner, |b| Ok(b.public_bundle(bid).to_b64url()))
    }

    pub fn sign_with_identity(
        &self,
        identity: Arc<FfiHybridIdentity>,
        cfg: Arc<FfiNamespaceConfig>,
    ) -> Result<String, FfiError> {
        let pb = with_ref(&self.inner, |b| Ok(b.public_bundle(None)))?;
        let kx: [u8; 32] = exact(&URL_SAFE_NO_PAD.decode(&pb.kx).map_err(inv)?, "kx")?;
        let xw: [u8; 1216] = exact(&URL_SAFE_NO_PAD.decode(&pb.xw).map_err(inv)?, "xw")?;
        let mk: [u8; 1568] = exact(&URL_SAFE_NO_PAD.decode(&pb.mk).map_err(inv)?, "mk")?;
        with_ref(&cfg.inner, |c| {
            with_ref(&identity.inner, |id| {
                let bid = id
                    .sign_bundle(c, &kx, &xw, &mk, &mut OsRng)
                    .map_err(crypto_err)?;
                serde_json::to_string(&bid).map_err(crypto_err)
            })
        })
    }

    pub fn sign_with_identity_deterministic(
        &self,
        identity: Arc<FfiHybridIdentity>,
        cfg: Arc<FfiNamespaceConfig>,
        mldsa_sign_seed: Vec<u8>,
    ) -> Result<String, FfiError> {
        let pb = with_ref(&self.inner, |b| Ok(b.public_bundle(None)))?;
        let kx: [u8; 32] = exact(&URL_SAFE_NO_PAD.decode(&pb.kx).map_err(inv)?, "kx")?;
        let xw: [u8; 1216] = exact(&URL_SAFE_NO_PAD.decode(&pb.xw).map_err(inv)?, "xw")?;
        let mk: [u8; 1568] = exact(&URL_SAFE_NO_PAD.decode(&pb.mk).map_err(inv)?, "mk")?;
        let ss: [u8; 32] = exact(&mldsa_sign_seed, "mldsa_sign_seed")?;
        with_ref(&cfg.inner, |c| {
            with_ref(&identity.inner, |id| {
                let bid = id
                    .sign_bundle_deterministic(c, &kx, &xw, &mk, &ss)
                    .map_err(crypto_err)?;
                serde_json::to_string(&bid).map_err(crypto_err)
            })
        })
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.inner)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

#[uniffi::export]
pub fn ffi_parse_public_bundle_b64url(b64url: String) -> Option<String> {
    PublicBundle::from_b64url(&b64url).and_then(|pb| serde_json::to_string(&pb).ok())
}

#[derive(uniffi::Object)]
pub struct FfiSealedStateGuard {
    inner: Mutex<Option<SealedStateGuard>>,
}

#[uniffi::export]
impl FfiSealedStateGuard {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Some(SealedStateGuard::new())),
        })
    }

    #[uniffi::constructor]
    pub fn for_slot(slot: String) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Some(SealedStateGuard::for_slot(slot))),
        })
    }

    pub fn set_slot(&self, slot: String) -> Result<(), FfiError> {
        with_mut(&self.inner, |g| {
            *g = std::mem::take(g).with_slot(slot);
            Ok(())
        })
    }

    pub fn slot(&self) -> Result<Option<String>, FfiError> {
        with_ref(&self.inner, |g| Ok(g.slot().map(str::to_string)))
    }

    #[uniffi::constructor]
    pub fn with_expected(generation: u64, save_token: Vec<u8>) -> Result<Arc<Self>, FfiError> {
        let tok: [u8; 16] = exact(&save_token, "save_token")?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(SealedStateGuard::with_expected(generation, tok))),
        }))
    }

    pub fn last_generation(&self) -> Result<Option<u64>, FfiError> {
        with_ref(&self.inner, |g| Ok(g.last_generation()))
    }

    pub fn last_save_token(&self) -> Result<Option<Vec<u8>>, FfiError> {
        with_ref(&self.inner, |g| Ok(g.last_save_token().map(|t| t.to_vec())))
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

#[derive(Serialize)]
struct SealedResultDto {
    blob_b64: String,
    generation: u64,
    save_token_b64: String,
}

#[derive(uniffi::Object)]
pub struct FfiSessionAcceptResult {
    session: Mutex<Option<Arc<FfiSession>>>,
    plaintext: Mutex<Option<Zeroizing<Vec<u8>>>>,
}

#[uniffi::export]
impl FfiSessionAcceptResult {
    pub fn session(&self) -> Result<Arc<FfiSession>, FfiError> {
        self.session
            .lock()
            .map_err(|_| crypto_err("mutex poisoned"))?
            .take()
            .ok_or(FfiError::Disposed)
    }

    pub fn take_plaintext(&self) -> Result<Vec<u8>, FfiError> {
        let pt = self
            .plaintext
            .lock()
            .map_err(|_| crypto_err("mutex poisoned"))?
            .take()
            .ok_or(FfiError::Disposed)?;
        Ok(pt.to_vec())
    }

    pub fn dispose(&self) {
        if let Some(s) = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            s.dispose();
        }
        self.plaintext
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }

    pub fn is_disposed(&self) -> bool {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_none()
            && self
                .plaintext
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none()
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

#[derive(uniffi::Record)]
pub struct FfiSessionImportResult {
    pub session: Arc<FfiSession>,
    pub guard: Arc<FfiSealedStateGuard>,
}

#[derive(uniffi::Object)]
pub struct FfiSession {
    inner: Mutex<Option<Session>>,
}

#[uniffi::export]
impl FfiSession {
    #[uniffi::constructor]
    pub fn begin(
        cfg: Arc<FfiNamespaceConfig>,
        me: Arc<FfiPrivateBundle>,
        my_id_json: Option<String>,
        their_bundle_json: String,
        context: String,
    ) -> Result<Arc<Self>, FfiError> {
        Self::begin_at(cfg, me, my_id_json, their_bundle_json, context, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    #[uniffi::constructor]
    pub fn begin_at(
        cfg: Arc<FfiNamespaceConfig>,
        me: Arc<FfiPrivateBundle>,
        my_id_json: Option<String>,
        their_bundle_json: String,
        context: String,
        now_unix_s: Option<u64>,
        revocations: Option<Arc<FfiRevocationStore>>,
    ) -> Result<Arc<Self>, FfiError> {
        let my_id = match my_id_json {
            Some(s) => Some(serde_json::from_str::<BundleIdentity>(&s).map_err(inv)?),
            None => None,
        };
        let their: PublicBundle = serde_json::from_str(&their_bundle_json).map_err(inv)?;
        let inner = with_ref(&cfg.inner, |c| {
            with_ref(&me.inner, |b| match revocations {
                Some(store_arc) => with_ref(&store_arc.inner, |s| {
                    Session::begin_at(c, b, my_id, &their, &context, now_unix_s, Some(s), &mut OsRng)
                        .ok_or_else(|| crypto_err("session begin failed"))
                }),
                None => Session::begin_at(c, b, my_id, &their, &context, now_unix_s, None, &mut OsRng)
                    .ok_or_else(|| crypto_err("session begin failed")),
            })
        })?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(inner)),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    #[uniffi::constructor]
    pub fn begin_with_seeds(
        cfg: Arc<FfiNamespaceConfig>,
        me: Arc<FfiPrivateBundle>,
        my_id_json: Option<String>,
        their_bundle_json: String,
        context: String,
        ek: Vec<u8>,
        xw_encap: Vec<u8>,
        mk_encap: Vec<u8>,
        dh_ratchet: Vec<u8>,
        kem_ratchet: Vec<u8>,
    ) -> Result<Arc<Self>, FfiError> {
        let my_id = match my_id_json {
            Some(s) => Some(serde_json::from_str::<BundleIdentity>(&s).map_err(inv)?),
            None => None,
        };
        let their: PublicBundle = serde_json::from_str(&their_bundle_json).map_err(inv)?;
        let seeds = BeginSeeds {
            ek: exact(&ek, "ek")?,
            xw_encap: exact(&xw_encap, "xw_encap")?,
            mk_encap: exact(&mk_encap, "mk_encap")?,
            dh_ratchet: exact(&dh_ratchet, "dh_ratchet")?,
            kem_ratchet: exact(&kem_ratchet, "kem_ratchet")?,
        };
        let inner = with_ref(&cfg.inner, |c| {
            with_ref(&me.inner, |b| {
                Session::begin_with_seeds(c, b, my_id, &their, &context, &seeds)
                    .ok_or_else(|| crypto_err("session begin_with_seeds failed"))
            })
        })?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(inner)),
        }))
    }

    pub fn prepare_responder_turn(&self) -> Result<(), FfiError> {
        with_mut(&self.inner, |s| {
            s.prepare_responder_turn(&mut OsRng).map_err(crypto_err)
        })
    }

    pub fn prepare_responder_turn_with_seeds(
        &self,
        dh_ratchet: Vec<u8>,
        kem_ratchet: Vec<u8>,
        xw_encap: Vec<u8>,
        auth_encap: Vec<u8>,
    ) -> Result<(), FfiError> {
        let seeds = TurnSeeds {
            dh_ratchet: exact(&dh_ratchet, "dh_ratchet")?,
            kem_ratchet: exact(&kem_ratchet, "kem_ratchet")?,
            xw_encap: exact(&xw_encap, "xw_encap")?,
            auth_encap: exact(&auth_encap, "auth_encap")?,
        };
        with_mut(&self.inner, |s| {
            s.prepare_responder_turn_with_seeds(&seeds)
                .map_err(crypto_err)
        })
    }

    pub fn can_seal(&self) -> Result<bool, FfiError> {
        with_ref(&self.inner, |s| Ok(s.can_seal()))
    }

    pub fn seal(
        &self,
        their_bundle_json: Option<String>,
        context: Option<String>,
        plaintext: Vec<u8>,
    ) -> Result<Vec<u8>, FfiError> {
        let target = match (their_bundle_json, context) {
            (Some(b), Some(c)) => Some((serde_json::from_str::<PublicBundle>(&b).map_err(inv)?, c)),
            _ => None,
        };
        with_mut(&self.inner, |s| {
            s.seal(
                target.as_ref().map(|(b, c)| (b, c.as_str())),
                &plaintext,
                &mut OsRng,
            )
            .map_err(crypto_err)
        })
    }

    pub fn seal_with_nonce(
        &self,
        their_bundle_json: Option<String>,
        context: Option<String>,
        plaintext: Vec<u8>,
        nonce: Vec<u8>,
    ) -> Result<Vec<u8>, FfiError> {
        let n: [u8; 16] = exact(&nonce, "nonce")?;
        let target = match (their_bundle_json, context) {
            (Some(b), Some(c)) => Some((serde_json::from_str::<PublicBundle>(&b).map_err(inv)?, c)),
            _ => None,
        };
        with_mut(&self.inner, |s| {
            s.seal_with_nonce(
                target.as_ref().map(|(b, c)| (b, c.as_str())),
                &plaintext,
                &n,
            )
            .map_err(crypto_err)
        })
    }

    pub fn open_json(&self, envelope: Vec<u8>) -> Result<String, FfiError> {
        with_mut(&self.inner, |s| {
            let out = match s.open(&envelope, &mut OsRng) {
                OpenOutcome::Opened(pt) => json!({
                    "status": "opened",
                    "plaintext_b64": STANDARD.encode(pt),
                }),
                OpenOutcome::Again => json!({ "status": "again" }),
                OpenOutcome::Drop => json!({ "status": "drop" }),
            };
            serde_json::to_string(&out).map_err(crypto_err)
        })
    }

    pub fn open_with_seeds_json(
        &self,
        envelope: Vec<u8>,
        dh_ratchet: Vec<u8>,
        kem_ratchet: Vec<u8>,
        xw_encap: Vec<u8>,
        auth_encap: Vec<u8>,
    ) -> Result<String, FfiError> {
        let seeds = TurnSeeds {
            dh_ratchet: exact(&dh_ratchet, "dh_ratchet")?,
            kem_ratchet: exact(&kem_ratchet, "kem_ratchet")?,
            xw_encap: exact(&xw_encap, "xw_encap")?,
            auth_encap: exact(&auth_encap, "auth_encap")?,
        };
        with_mut(&self.inner, |s| {
            let out = match s.open_with_seeds(&envelope, &seeds) {
                OpenOutcome::Opened(pt) => json!({
                    "status": "opened",
                    "plaintext_b64": STANDARD.encode(pt),
                }),
                OpenOutcome::Again => json!({ "status": "again" }),
                OpenOutcome::Drop => json!({ "status": "drop" }),
            };
            serde_json::to_string(&out).map_err(crypto_err)
        })
    }

    pub fn matches_header_tag(&self, envelope: Vec<u8>) -> Result<bool, FfiError> {
        with_ref(&self.inner, |s| Ok(s.matches_header_tag(&envelope)))
    }

    pub fn safety_number(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |s| Ok(s.safety_number().join(" ")))
    }

    pub fn safety_number_json(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |s| {
            serde_json::to_string(&s.safety_number()).map_err(crypto_err)
        })
    }

    pub fn session_hash_b64(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |s| Ok(STANDARD.encode(s.session_hash())))
    }

    pub fn peer_identity_json(&self) -> Result<Option<String>, FfiError> {
        with_ref(&self.inner, |s| {
            Ok(s.peer_identity()
                .and_then(|fp| serde_json::to_string(fp).ok()))
        })
    }

    pub fn peer_delegation_json(&self) -> Result<Option<String>, FfiError> {
        with_ref(&self.inner, |s| {
            Ok(s.peer_delegation()
                .and_then(|d| serde_json::to_string(d).ok()))
        })
    }

    pub fn peer_delegation_valid(
        &self,
        now_unix_s: Option<u64>,
        revocations: Option<Arc<FfiRevocationStore>>,
    ) -> Result<bool, FfiError> {
        with_ref(&self.inner, |s| match revocations {
            Some(store_arc) => with_ref(&store_arc.inner, |st| {
                Ok(s.is_delegation_valid(now_unix_s, Some(st)))
            }),
            None => Ok(s.is_delegation_valid(now_unix_s, None)),
        })
    }

    pub fn seal_at(
        &self,
        their_bundle_json: Option<String>,
        context: Option<String>,
        plaintext: Vec<u8>,
        now_unix_s: Option<u64>,
        revocations: Option<Arc<FfiRevocationStore>>,
    ) -> Result<Vec<u8>, FfiError> {
        let target = match (their_bundle_json, context) {
            (Some(b), Some(c)) => Some((serde_json::from_str::<PublicBundle>(&b).map_err(inv)?, c)),
            _ => None,
        };
        with_mut(&self.inner, |s| {
            let valid = match revocations {
                Some(store_arc) => with_ref(&store_arc.inner, |st| {
                    Ok(s.is_delegation_valid(now_unix_s, Some(st)))
                })?,
                None => s.is_delegation_valid(now_unix_s, None),
            };
            if !valid {
                return Err(inv("session delegation expired or revoked"));
            }
            s.seal(
                target.as_ref().map(|(b, c)| (b, c.as_str())),
                &plaintext,
                &mut OsRng,
            )
            .map_err(crypto_err)
        })
    }

    pub fn open_at_json(
        &self,
        envelope: Vec<u8>,
        now_unix_s: Option<u64>,
        revocations: Option<Arc<FfiRevocationStore>>,
    ) -> Result<String, FfiError> {
        with_mut(&self.inner, |s| {
            let valid = match revocations {
                Some(store_arc) => with_ref(&store_arc.inner, |st| {
                    Ok(s.is_delegation_valid(now_unix_s, Some(st)))
                })?,
                None => s.is_delegation_valid(now_unix_s, None),
            };
            if !valid {
                return Ok(r#"{"status":"drop"}"#.to_string());
            }
            let out = match s.open(&envelope, &mut OsRng) {
                OpenOutcome::Opened(pt) => json!({
                    "status": "opened",
                    "plaintext_b64": STANDARD.encode(pt),
                }),
                OpenOutcome::Again => json!({ "status": "again" }),
                OpenOutcome::Drop => json!({ "status": "drop" }),
            };
            serde_json::to_string(&out).map_err(crypto_err)
        })
    }

    pub fn export_sealed_json(
        &self,
        storage_key: Vec<u8>,
        guard: Arc<FfiSealedStateGuard>,
    ) -> Result<String, FfiError> {
        let k: [u8; 32] = exact(&storage_key, "storage_key")?;
        with_ref(&self.inner, |s| {
            with_mut(&guard.inner, |g| {
                let (blob, generation, save_token) =
                    s.export_sealed(&k, g, &mut OsRng).map_err(crypto_err)?;
                serde_json::to_string(&SealedResultDto {
                    blob_b64: STANDARD.encode(blob),
                    generation,
                    save_token_b64: STANDARD.encode(save_token),
                })
                .map_err(crypto_err)
            })
        })
    }

    pub fn export_sealed_deterministic_json(
        &self,
        storage_key: Vec<u8>,
        guard: Arc<FfiSealedStateGuard>,
        nonce: Vec<u8>,
        save_token: Vec<u8>,
    ) -> Result<String, FfiError> {
        let k: [u8; 32] = exact(&storage_key, "storage_key")?;
        let n: [u8; 12] = exact(&nonce, "nonce")?;
        let tok: [u8; 16] = exact(&save_token, "save_token")?;
        with_ref(&self.inner, |s| {
            with_mut(&guard.inner, |g| {
                let (blob, generation, out_tok) = s
                    .export_sealed_deterministic(&k, g, &n, &tok)
                    .map_err(crypto_err)?;
                serde_json::to_string(&SealedResultDto {
                    blob_b64: STANDARD.encode(blob),
                    generation,
                    save_token_b64: STANDARD.encode(out_tok),
                })
                .map_err(crypto_err)
            })
        })
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.inner)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

#[uniffi::export]
pub fn ffi_session_accept(
    cfg: Arc<FfiNamespaceConfig>,
    me: Arc<FfiPrivateBundle>,
    my_id_json: Option<String>,
    envelope: Vec<u8>,
    context: String,
) -> Result<Option<Arc<FfiSessionAcceptResult>>, FfiError> {
    ffi_session_accept_at(cfg, me, my_id_json, envelope, context, None, None)
}

#[uniffi::export]
pub fn ffi_session_accept_at(
    cfg: Arc<FfiNamespaceConfig>,
    me: Arc<FfiPrivateBundle>,
    my_id_json: Option<String>,
    envelope: Vec<u8>,
    context: String,
    now_unix_s: Option<u64>,
    revocations: Option<Arc<FfiRevocationStore>>,
) -> Result<Option<Arc<FfiSessionAcceptResult>>, FfiError> {
    let my_id = match my_id_json {
        Some(s) => Some(serde_json::from_str::<BundleIdentity>(&s).map_err(inv)?),
        None => None,
    };
    with_ref(&cfg.inner, |c| {
        with_ref(&me.inner, |b| {
            let res = match revocations {
                Some(store_arc) => with_ref(&store_arc.inner, |s| {
                    Ok(Session::accept_at(c, b, my_id, &envelope, &context, now_unix_s, Some(s)))
                })?,
                None => Session::accept_at(c, b, my_id, &envelope, &context, now_unix_s, None),
            };
            Ok(res.map(|(s, pt)| {
                Arc::new(FfiSessionAcceptResult {
                    session: Mutex::new(Some(Arc::new(FfiSession {
                        inner: Mutex::new(Some(s)),
                    }))),
                    plaintext: Mutex::new(Some(Zeroizing::new(pt))),
                })
            }))
        })
    })
}

#[uniffi::export]
pub fn ffi_session_import_sealed(
    cfg: Arc<FfiNamespaceConfig>,
    storage_key: Vec<u8>,
    blob: Vec<u8>,
    expected: Arc<FfiSealedStateGuard>,
) -> Result<FfiSessionImportResult, FfiError> {
    ffi_session_import_sealed_at(cfg, storage_key, blob, expected, None, None)
}

#[uniffi::export]
pub fn ffi_session_import_sealed_at(
    cfg: Arc<FfiNamespaceConfig>,
    storage_key: Vec<u8>,
    blob: Vec<u8>,
    expected: Arc<FfiSealedStateGuard>,
    now_unix_s: Option<u64>,
    revocations: Option<Arc<FfiRevocationStore>>,
) -> Result<FfiSessionImportResult, FfiError> {
    let k: [u8; 32] = exact(&storage_key, "storage_key")?;
    with_ref(&cfg.inner, |c| {
        with_ref(&expected.inner, |exp| {
            let (s, g) = match revocations {
                Some(store_arc) => with_ref(&store_arc.inner, |st| {
                    Session::import_sealed_at(c, &k, &blob, exp, now_unix_s, Some(st))
                        .map_err(crypto_err)
                })?,
                None => Session::import_sealed_at(c, &k, &blob, exp, now_unix_s, None)
                    .map_err(crypto_err)?,
            };
            Ok(FfiSessionImportResult {
                session: Arc::new(FfiSession {
                    inner: Mutex::new(Some(s)),
                }),
                guard: Arc::new(FfiSealedStateGuard {
                    inner: Mutex::new(Some(g)),
                }),
            })
        })
    })
}

// ---------------------------------------------------------------------------
// MailboxEngine
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PollItemDto {
    seq: String,
    payload_b64: String,
}

#[derive(uniffi::Object)]
pub struct FfiMailboxEngine {
    inner: Mutex<Option<MailboxEngine>>,
}

#[uniffi::export]
impl FfiMailboxEngine {
    #[uniffi::constructor]
    pub fn new(
        cfg: Arc<FfiNamespaceConfig>,
        secret: Arc<FfiRoomSecret>,
        rotation_mode: String,
        lookback_days: u32,
    ) -> Result<Arc<Self>, FfiError> {
        let rot = parse_rotation(&rotation_mode, lookback_days)?;
        let engine = with_ref(&cfg.inner, |c| {
            with_ref(&secret.inner, |s| {
                Ok(MailboxEngine::new(c.clone(), s.clone(), rot))
            })
        })?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(engine)),
        }))
    }

    pub fn build_deposit_json(
        &self,
        now_unix_s: u64,
        inner_json: String,
    ) -> Result<String, FfiError> {
        with_ref(&self.inner, |m| {
            let dep = m
                .build_deposit(now_unix_s, &inner_json, &mut OsRng)
                .map_err(crypto_err)?;
            serde_json::to_string(&json!({
                "bucket": dep.bucket,
                "mailbox_room_id": dep.mailbox_room_id,
                "blob_b64": STANDARD.encode(dep.blob),
            }))
            .map_err(crypto_err)
        })
    }

    pub fn build_deposit_with_iv_json(
        &self,
        now_unix_s: u64,
        inner_json: String,
        random_iv: Vec<u8>,
    ) -> Result<String, FfiError> {
        let iv: [u8; 12] = exact(&random_iv, "random_iv")?;
        with_ref(&self.inner, |m| {
            let dep = m
                .build_deposit_with_iv(now_unix_s, &inner_json, &iv)
                .map_err(crypto_err)?;
            serde_json::to_string(&json!({
                "bucket": dep.bucket,
                "mailbox_room_id": dep.mailbox_room_id,
                "blob_b64": STANDARD.encode(dep.blob),
            }))
            .map_err(crypto_err)
        })
    }

    pub fn build_revocation_deposit_json(
        &self,
        now_unix_s: u64,
        tombstone_json: String,
    ) -> Result<String, FfiError> {
        let tomb: RevocationTombstone = serde_json::from_str(&tombstone_json).map_err(inv)?;
        with_ref(&self.inner, |m| {
            let dep = m
                .build_revocation_deposit(now_unix_s, &tomb, &mut OsRng)
                .map_err(crypto_err)?;
            serde_json::to_string(&json!({
                "bucket": dep.bucket,
                "mailbox_room_id": dep.mailbox_room_id,
                "blob_b64": STANDARD.encode(dep.blob),
            }))
            .map_err(crypto_err)
        })
    }

    pub fn poll_targets_json(&self, now_unix_s: u64) -> Result<String, FfiError> {
        self.poll_targets_for_json(String::new(), now_unix_s)
    }

    pub fn poll_targets_for_json(
        &self,
        endpoint_id: String,
        now_unix_s: u64,
    ) -> Result<String, FfiError> {
        with_ref(&self.inner, |m| {
            let targets: Vec<Value> = m
                .poll_targets_for(&endpoint_id, now_unix_s)
                .into_iter()
                .map(|t| {
                    json!({
                        "bucket": t.bucket,
                        "mailbox_room_id": t.mailbox_room_id,
                        "after_seq": t.after_seq,
                    })
                })
                .collect();
            serde_json::to_string(&targets).map_err(crypto_err)
        })
    }

    pub fn ingest_polled_json(
        &self,
        bucket: String,
        oldest_seq: Option<String>,
        items_json: String,
    ) -> Result<String, FfiError> {
        self.ingest_polled_for_json(String::new(), bucket, oldest_seq, items_json)
    }

    pub fn ingest_polled_for_json(
        &self,
        endpoint_id: String,
        bucket: String,
        oldest_seq: Option<String>,
        items_json: String,
    ) -> Result<String, FfiError> {
        let items: Vec<PollItemDto> = serde_json::from_str(&items_json).map_err(inv)?;
        let mut decoded = Vec::with_capacity(items.len());
        for it in items {
            if let Ok(bytes) = STANDARD.decode(&it.payload_b64) {
                decoded.push((it.seq, bytes));
            }
        }
        let refs: Vec<(&str, &[u8])> = decoded
            .iter()
            .map(|(s, b)| (s.as_str(), b.as_slice()))
            .collect();
        with_mut(&self.inner, |m| {
            let messages = m.ingest_polled_for(&endpoint_id, &bucket, oldest_seq.as_deref(), &refs);
            serde_json::to_string(&messages).map_err(crypto_err)
        })
    }

    pub fn ingest_polled_items_for_json(
        &self,
        endpoint_id: String,
        bucket: String,
        oldest_seq: Option<String>,
        items_json: String,
    ) -> Result<String, FfiError> {
        let items: Vec<PollItemDto> = serde_json::from_str(&items_json).map_err(inv)?;
        let mut decoded = Vec::with_capacity(items.len());
        for it in items {
            if let Ok(bytes) = STANDARD.decode(&it.payload_b64) {
                decoded.push((it.seq, bytes));
            }
        }
        let refs: Vec<(&str, &[u8])> = decoded
            .iter()
            .map(|(s, b)| (s.as_str(), b.as_slice()))
            .collect();
        with_mut(&self.inner, |m| {
            let entries: Vec<Value> = m
                .ingest_polled_items_for(&endpoint_id, &bucket, oldest_seq.as_deref(), &refs)
                .into_iter()
                .map(|it| {
                    json!({
                        "bucket": it.bucket,
                        "seq": it.seq,
                        "value": it.value,
                    })
                })
                .collect();
            serde_json::to_string(&entries).map_err(crypto_err)
        })
    }

    pub fn open_blob_in_bucket_json(
        &self,
        bucket: String,
        blob: Vec<u8>,
    ) -> Result<Option<String>, FfiError> {
        with_ref(&self.inner, |m| {
            Ok(m.open_blob_in_bucket(&bucket, &blob)
                .and_then(|v| serde_json::to_string(&v).ok()))
        })
    }

    pub fn set_cursor_for(
        &self,
        endpoint_id: String,
        bucket: String,
        seq_decimal: String,
    ) -> Result<(), FfiError> {
        with_mut(&self.inner, |m| {
            m.set_cursor_for(&endpoint_id, &bucket, &seq_decimal)
                .map_err(inv)
        })
    }

    pub fn export_cursors_json(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |m| m.export_cursors_json().map_err(crypto_err))
    }

    pub fn import_cursors_json(&self, cursors_json: String) -> Result<(), FfiError> {
        with_mut(&self.inner, |m| {
            m.import_cursors_json(&cursors_json).map_err(inv)
        })
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

// ---------------------------------------------------------------------------
// RoomEngine
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum RoomInputDto {
    RosterUpdate {
        peers: Vec<String>,
    },
    WsSignal {
        from: String,
        payload: String,
    },
    DcText {
        from: String,
        text: String,
    },
    DcBinary {
        from: String,
        data_b64: String,
    },
    DcOpen {
        peer_id: String,
    },
    DcClosed {
        peer_id: String,
    },
    PubsubFrame {
        from: String,
        payload: String,
    },
    LocalOffer {
        peer_id: String,
        sdp: String,
    },
    LocalAnswer {
        peer_id: String,
        sdp: String,
    },
    LocalIceCandidate {
        peer_id: String,
        candidate: Option<String>,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u32>,
    },
    SendJson {
        payload: Value,
    },
    SendBinary {
        data_b64: String,
    },
    SetPeerDirectTrust {
        peer_id: String,
        trusted: bool,
    },
    SetHasTurnServers {
        available: bool,
    },
    SendRevocation {
        tombstone: Value,
    },
    IngestRevocation {
        tombstone: Value,
    },
    PinRoot {
        root_fingerprint_hex: String,
    },
    ImportRevocations {
        store_json: String,
    },
    EnableMedia {
        enabled: bool,
    },
    TimerTick,
}

fn command_to_value(cmd: RoomCommand) -> Value {
    match cmd {
        RoomCommand::SendWsSignal { to, payload } => {
            json!({ "type": "send_ws_signal", "to": to, "payload": payload })
        }
        RoomCommand::SendDcText { to, text } => {
            json!({ "type": "send_dc_text", "to": to, "text": text })
        }
        RoomCommand::SendDcBinary { to, data } => {
            json!({ "type": "send_dc_binary", "to": to, "data_b64": STANDARD.encode(data) })
        }
        RoomCommand::SendPubsub { topic, payload } => {
            json!({ "type": "send_pubsub", "topic": topic, "payload": payload })
        }
        RoomCommand::CreatePeerConnection {
            peer_id,
            channel_label,
            relay_only,
            ice_restart,
        } => json!({
            "type": "create_peer_connection",
            "peer_id": peer_id,
            "channel_label": channel_label,
            "relay_only": relay_only,
            "ice_restart": ice_restart,
        }),
        RoomCommand::CreateOffer { peer_id } => {
            json!({ "type": "create_offer", "peer_id": peer_id })
        }
        RoomCommand::CreateAnswer {
            peer_id,
            remote_sdp,
        } => json!({ "type": "create_answer", "peer_id": peer_id, "remote_sdp": remote_sdp }),
        RoomCommand::SetRemoteAnswer {
            peer_id,
            remote_sdp,
        } => json!({ "type": "set_remote_answer", "peer_id": peer_id, "remote_sdp": remote_sdp }),
        RoomCommand::AddIceCandidate {
            peer_id,
            candidate,
            sdp_mid,
            sdp_mline_index,
        } => json!({
            "type": "add_ice_candidate",
            "peer_id": peer_id,
            "candidate": candidate,
            "sdp_mid": sdp_mid,
            "sdp_mline_index": sdp_mline_index,
        }),
        RoomCommand::ClosePeerConnection { peer_id } => {
            json!({ "type": "close_peer_connection", "peer_id": peer_id })
        }
        RoomCommand::EmitPeerVerified {
            peer_id,
            identity,
            delegation,
        } => json!({
            "type": "emit_peer_verified",
            "peer_id": peer_id,
            "identity": identity,
            "delegation": delegation,
        }),
        RoomCommand::EmitIdentityRevoked { root, tombstone } => {
            json!({ "type": "emit_identity_revoked", "root": root, "tombstone": tombstone })
        }
        RoomCommand::EmitSelfDelegationInvalid { reason } => {
            json!({ "type": "emit_self_delegation_invalid", "reason": reason })
        }
        RoomCommand::EmitPeerLeft { peer_id } => {
            json!({ "type": "emit_peer_left", "peer_id": peer_id })
        }
        RoomCommand::EmitMessage { from, payload } => {
            json!({ "type": "emit_message", "from": from, "payload": payload })
        }
        RoomCommand::EmitBinary { from, data } => {
            json!({ "type": "emit_binary", "from": from, "data_b64": STANDARD.encode(data) })
        }
        RoomCommand::EmitAssemblyDropped { from, id, reason } => json!({
            "type": "emit_assembly_dropped",
            "from": from,
            "id": id,
            "reason": drop_reason_str(reason),
        }),
        RoomCommand::EmitDirectPolicyChanged {
            peer_id,
            allow_direct,
        } => json!({
            "type": "emit_direct_policy_changed",
            "peer_id": peer_id,
            "allow_direct": allow_direct,
        }),
        RoomCommand::EmitMediaEpochChanged {
            peer_id,
            epoch,
            gen,
            purge_prior,
        } => json!({
            "type": "emit_media_epoch_changed",
            "peer_id": peer_id,
            "epoch": epoch,
            "gen": gen,
            "purge_prior": purge_prior,
        }),
        RoomCommand::EmitMediaSignal { from, payload } => json!({
            "type": "emit_media_signal",
            "from": from,
            "payload": payload,
        }),
    }
}

#[derive(uniffi::Object)]
pub struct FfiRoomEngine {
    inner: Mutex<Option<RoomEngine>>,
}

#[uniffi::export]
impl FfiRoomEngine {
    #[allow(clippy::too_many_arguments)]
    #[uniffi::constructor]
    pub fn new(
        cfg: Arc<FfiNamespaceConfig>,
        secret: Arc<FfiRoomSecret>,
        self_peer_id: String,
        identity: Option<Arc<FfiHybridIdentity>>,
        ip_privacy: String,
        has_turn_servers: bool,
        limits_json: Option<String>,
        now_ms: u64,
    ) -> Result<Arc<Self>, FfiError> {
        let privacy = parse_ip_privacy(&ip_privacy)?;
        let limits: RoomLimits = match limits_json {
            Some(ref s) if !s.trim().is_empty() => serde_json::from_str(s).map_err(inv)?,
            _ => RoomLimits::default(),
        };
        let owned_id = match identity {
            Some(id_arc) => Some(with_ref(&id_arc.inner, |id| Ok(id.clone()))?),
            None => None,
        };
        let engine = with_ref(&cfg.inner, |c| {
            with_ref(&secret.inner, |s| {
                RoomEngine::new(
                    c.clone(),
                    s.clone(),
                    self_peer_id,
                    owned_id,
                    privacy,
                    has_turn_servers,
                    limits,
                    now_ms,
                    &mut OsRng,
                )
                .map_err(inv)
            })
        })?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(engine)),
        }))
    }

    pub fn room_id(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |r| Ok(r.room_id().to_string()))
    }

    pub fn pubsub_topic(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |r| Ok(r.pubsub_topic().to_string()))
    }

    pub fn self_peer_id(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |r| Ok(r.self_peer_id().to_string()))
    }

    pub fn verified_peers_json(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |r| {
            serde_json::to_string(&r.verified_peers()).map_err(crypto_err)
        })
    }

    pub fn peer_allow_direct(&self, peer_id: String) -> Result<bool, FfiError> {
        with_ref(&self.inner, |r| Ok(r.peer_allow_direct(&peer_id)))
    }

    pub fn recommended_tick_ms(&self) -> Result<u64, FfiError> {
        with_ref(&self.inner, |r| Ok(r.recommended_tick_ms()))
    }

    pub fn peer_delegation_json(&self, peer_id: String) -> Result<Option<String>, FfiError> {
        with_ref(&self.inner, |r| {
            Ok(r.peer_delegation(&peer_id)
                .and_then(|d| serde_json::to_string(d).ok()))
        })
    }

    pub fn peer_public_keys_json(&self, peer_id: String) -> Result<Option<String>, FfiError> {
        with_ref(&self.inner, |r| {
            Ok(r.peer_public_keys(&peer_id)
                .and_then(|pk| serde_json::to_string(pk).ok()))
        })
    }

    pub fn peer_transport(&self, peer_id: String) -> Result<Option<String>, FfiError> {
        with_ref(&self.inner, |r| {
            Ok(r.peer_transport(&peer_id).map(ToString::to_string))
        })
    }

    pub fn drain_pending_commands_json(&self) -> Result<String, FfiError> {
        with_mut(&self.inner, |r| {
            let out = r.drain_pending_commands();
            let cmds: Vec<Value> = out.into_iter().map(command_to_value).collect();
            serde_json::to_string(&cmds).map_err(crypto_err)
        })
    }

    pub fn send_json_to_json(
        &self,
        now_ms: u64,
        to: String,
        payload_json: String,
    ) -> Result<String, FfiError> {
        let payload: Value = serde_json::from_str(&payload_json).map_err(inv)?;
        with_mut(&self.inner, |r| {
            let out = r
                .send_json_to(now_ms, &mut OsRng, &to, payload)
                .map_err(|e| match e {
                    ap2p_core::CoreError::PeerNotVerified => {
                        FfiError::PeerNotFound { peer_id: to.clone() }
                    }
                    other => inv(other),
                })?;
            let cmds: Vec<Value> = out.into_iter().map(command_to_value).collect();
            serde_json::to_string(&cmds).map_err(crypto_err)
        })
    }

    pub fn send_binary_to_json(
        &self,
        now_ms: u64,
        to: String,
        data: Vec<u8>,
    ) -> Result<String, FfiError> {
        with_mut(&self.inner, |r| {
            let out = r
                .send_binary_to(now_ms, &mut OsRng, &to, &data)
                .map_err(|e| match e {
                    ap2p_core::CoreError::PeerNotVerified => {
                        FfiError::PeerNotFound { peer_id: to.clone() }
                    }
                    other => inv(other),
                })?;
            let cmds: Vec<Value> = out.into_iter().map(command_to_value).collect();
            serde_json::to_string(&cmds).map_err(crypto_err)
        })
    }

    pub fn revocations_json(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |r| Ok(r.revocations_json()))
    }

    pub fn self_delegation_usable(&self, now_ms: u64) -> Result<bool, FfiError> {
        with_ref(&self.inner, |r| Ok(r.self_delegation_usable(now_ms)))
    }

    pub fn pin_root(&self, root_fp_hex: String) -> Result<(), FfiError> {
        with_mut(&self.inner, |r| r.pin_root(&root_fp_hex).map_err(inv))
    }

    pub fn import_revocations_store_json(
        &self,
        now_ms: u64,
        store: Arc<FfiRevocationStore>,
    ) -> Result<String, FfiError> {
        with_ref(&store.inner, |s| {
            with_mut(&self.inner, |r| {
                let cmds: Vec<Value> = r
                    .import_revocations_from_store(now_ms, &mut OsRng, s)
                    .map_err(inv)?
                    .into_iter()
                    .map(command_to_value)
                    .collect();
                serde_json::to_string(&cmds).map_err(crypto_err)
            })
        })
    }

    pub fn sync_from_revocations_json(
        &self,
        now_ms: u64,
        store: Arc<FfiRevocationStore>,
    ) -> Result<String, FfiError> {
        with_ref(&store.inner, |s| {
            with_mut(&self.inner, |r| {
                let cmds: Vec<Value> = r
                    .sync_from_revocations(now_ms, &mut OsRng, s)
                    .map_err(inv)?
                    .into_iter()
                    .map(command_to_value)
                    .collect();
                serde_json::to_string(&cmds).map_err(crypto_err)
            })
        })
    }

    pub fn export_revocations_into(&self, store: Arc<FfiRevocationStore>) -> Result<(), FfiError> {
        let snap = with_ref(&self.inner, |r| Ok(r.revocations().clone()))?;
        with_mut(&store.inner, |s| s.merge_from(&snap).map_err(inv))
    }

    pub fn handle_input_json(&self, now_ms: u64, input_json: String) -> Result<String, FfiError> {
        let dto: RoomInputDto = serde_json::from_str(&input_json).map_err(inv)?;
        let input = match dto {
            RoomInputDto::RosterUpdate { peers } => RoomInput::RosterUpdate { peers },
            RoomInputDto::WsSignal { from, payload } => RoomInput::WsSignal { from, payload },
            RoomInputDto::DcText { from, text } => RoomInput::DcText { from, text },
            RoomInputDto::DcBinary { from, data_b64 } => RoomInput::DcBinary {
                from,
                data: STANDARD.decode(&data_b64).map_err(inv)?,
            },
            RoomInputDto::DcOpen { peer_id } => RoomInput::DcOpen { peer_id },
            RoomInputDto::DcClosed { peer_id } => RoomInput::DcClosed { peer_id },
            RoomInputDto::PubsubFrame { from, payload } => RoomInput::PubsubFrame { from, payload },
            RoomInputDto::LocalOffer { peer_id, sdp } => RoomInput::LocalOffer { peer_id, sdp },
            RoomInputDto::LocalAnswer { peer_id, sdp } => RoomInput::LocalAnswer { peer_id, sdp },
            RoomInputDto::LocalIceCandidate {
                peer_id,
                candidate,
                sdp_mid,
                sdp_mline_index,
            } => RoomInput::LocalIceCandidate {
                peer_id,
                candidate,
                sdp_mid,
                sdp_mline_index,
            },
            RoomInputDto::SendJson { payload } => RoomInput::SendJson { payload },
            RoomInputDto::SendBinary { data_b64 } => RoomInput::SendBinary {
                data: STANDARD.decode(&data_b64).map_err(inv)?,
            },
            RoomInputDto::SetPeerDirectTrust { peer_id, trusted } => {
                RoomInput::SetPeerDirectTrust { peer_id, trusted }
            }
            RoomInputDto::SetHasTurnServers { available } => {
                RoomInput::SetHasTurnServers { available }
            }
            RoomInputDto::SendRevocation { tombstone } => RoomInput::SendRevocation {
                tombstone: serde_json::from_value(tombstone).map_err(inv)?,
            },
            RoomInputDto::IngestRevocation { tombstone } => RoomInput::IngestRevocation {
                tombstone: serde_json::from_value(tombstone).map_err(inv)?,
            },
            RoomInputDto::PinRoot {
                root_fingerprint_hex,
            } => RoomInput::PinRoot {
                root_fingerprint_hex,
            },
            RoomInputDto::ImportRevocations { store_json } => {
                RoomInput::ImportRevocations { store_json }
            }
            RoomInputDto::EnableMedia { enabled } => RoomInput::EnableMedia { enabled },
            RoomInputDto::TimerTick => RoomInput::TimerTick,
        };
        with_mut(&self.inner, |r| {
            let out_cmds = match input {
                RoomInput::ImportRevocations { store_json } => r
                    .import_revocations(now_ms, &mut OsRng, &store_json)
                    .map_err(inv)?,
                RoomInput::PinRoot {
                    root_fingerprint_hex,
                } => {
                    r.pin_root(&root_fingerprint_hex).map_err(inv)?;
                    Vec::new()
                }
                RoomInput::SendRevocation { tombstone } => r
                    .send_revocation(now_ms, &mut OsRng, tombstone)
                    .map_err(inv)?,
                RoomInput::IngestRevocation { tombstone } => r
                    .ingest_revocation(now_ms, &mut OsRng, tombstone)
                    .map_err(inv)?,
                other => r.handle_input(now_ms, &mut OsRng, other),
            };
            let cmds: Vec<Value> = out_cmds.into_iter().map(command_to_value).collect();
            serde_json::to_string(&cmds).map_err(crypto_err)
        })
    }

    pub fn enable_media(&self, now_ms: u64, enabled: bool) -> Result<String, FfiError> {
        with_mut(&self.inner, |r| {
            let cmds: Vec<Value> = r
                .enable_media(now_ms, &mut OsRng, enabled)
                .into_iter()
                .map(command_to_value)
                .collect();
            serde_json::to_string(&cmds).map_err(crypto_err)
        })
    }

    pub fn media_enabled(&self) -> Result<bool, FfiError> {
        with_ref(&self.inner, |r| Ok(r.media_enabled()))
    }

    pub fn rotate_media_epoch_json(&self, now_ms: u64) -> Result<String, FfiError> {
        with_mut(&self.inner, |r| {
            let cmds: Vec<Value> = r
                .rotate_media_epoch(now_ms, &mut OsRng)
                .into_iter()
                .map(command_to_value)
                .collect();
            serde_json::to_string(&cmds).map_err(crypto_err)
        })
    }

    pub fn send_media_signal_json(
        &self,
        now_ms: u64,
        to: String,
        payload_json: String,
    ) -> Result<String, FfiError> {
        let payload: Value = serde_json::from_str(&payload_json).map_err(inv)?;
        with_mut(&self.inner, |r| {
            let cmds: Vec<Value> = r
                .send_media_signal(now_ms, &to, &payload)
                .into_iter()
                .map(command_to_value)
                .collect();
            serde_json::to_string(&cmds).map_err(crypto_err)
        })
    }

    pub fn outbound_media_key(&self, now_ms: u64) -> Result<Arc<FfiMediaEpochKey>, FfiError> {
        let key = with_mut(&self.inner, |r| r.outbound_media_key(now_ms).map_err(inv))?;
        Ok(Arc::new(FfiMediaEpochKey {
            inner: Mutex::new(Some(key)),
        }))
    }

    pub fn inbound_media_key(
        &self,
        peer_id: String,
        now_ms: u64,
    ) -> Result<Option<Arc<FfiMediaEpochKey>>, FfiError> {
        let key = with_ref(&self.inner, |r| Ok(r.inbound_media_key(&peer_id, now_ms)))?;
        Ok(key.map(|k| {
            Arc::new(FfiMediaEpochKey {
                inner: Mutex::new(Some(k)),
            })
        }))
    }

    pub fn peer_media_rtc_policy(
        &self,
        peer_id: String,
        now_ms: u64,
    ) -> Result<FfiMediaRtcPolicy, FfiError> {
        with_ref(&self.inner, |r| {
            let p = r.peer_media_rtc_policy(&peer_id, now_ms);
            Ok(FfiMediaRtcPolicy {
                allowed: p.allowed,
                relay_only: p.relay_only,
            })
        })
    }

    pub fn peer_safety_number(
        &self,
        peer_id: String,
        now_ms: u64,
    ) -> Result<Option<Vec<String>>, FfiError> {
        with_ref(&self.inner, |r| Ok(r.peer_safety_number(&peer_id, now_ms)))
    }

    pub fn media_safety_number(&self, now_ms: u64) -> Result<Option<Vec<String>>, FfiError> {
        with_ref(&self.inner, |r| Ok(r.media_safety_number(now_ms)))
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.inner)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

// ---------------------------------------------------------------------------
// Encrypted Merkle blobs (AP2B), CIDv1/CARv1, and AP2F v1 framing
// ---------------------------------------------------------------------------

#[derive(uniffi::Record)]
pub struct FfiPackedCar {
    pub descriptor_json: String,
    pub car_bytes: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct FfiAp2fFrame {
    pub kind: u8,
    pub transfer_id: Vec<u8>,
    pub index: u32,
    pub total: u32,
    pub target_peer: Option<String>,
    pub body: Vec<u8>,
}

#[uniffi::export]
pub fn generate_blob_key() -> String {
    let mut raw = Zeroizing::new(vec![0u8; BLOB_COMBINED_KEY_LEN]);
    OsRng.fill_bytes(&mut raw);
    let key = BlobKey::from_combined(&raw).expect("40-byte blob key");
    raw.zeroize();
    key.to_b64url()
}

#[uniffi::export]
pub fn pack_encrypted_blob_to_car(
    plaintext: Vec<u8>,
    key_b64url: String,
    chunk_size: u32,
) -> Result<FfiPackedCar, FfiError> {
    let key = BlobKey::from_b64url(&key_b64url).map_err(inv)?;
    let (desc, car_bytes) =
        core_pack_encrypted_blob_to_car(&plaintext, &key, chunk_size).map_err(inv)?;
    let descriptor_json = String::from_utf8(desc.encode_json().map_err(inv)?).map_err(inv)?;
    Ok(FfiPackedCar {
        descriptor_json,
        car_bytes,
    })
}

#[uniffi::export]
pub fn unpack_and_decrypt_car(
    car_bytes: Vec<u8>,
    descriptor_json: String,
    max_car_bytes: u32,
) -> Result<Vec<u8>, FfiError> {
    let desc = BlobDescriptor::decode_json(descriptor_json.as_bytes(), false).map_err(inv)?;
    core_unpack_and_decrypt_car(&car_bytes, &desc, max_car_bytes as usize).map_err(crypto_err)
}

#[uniffi::export]
pub fn verify_blob_plaintext(descriptor_json: String, plaintext: Vec<u8>) -> bool {
    let Ok(desc) = BlobDescriptor::decode_json(descriptor_json.as_bytes(), true) else {
        return false;
    };
    core_verify_blob_plaintext(&desc, &plaintext)
}

#[uniffi::export]
pub fn encrypt_blob_chunk(
    key_b64url: String,
    chunk_size: u32,
    total_size: u64,
    index: u32,
    is_last: bool,
    plaintext: Vec<u8>,
) -> Result<Vec<u8>, FfiError> {
    let key = BlobKey::from_b64url(&key_b64url).map_err(inv)?;
    encrypt_chunk(&key, chunk_size, total_size, index, is_last, &plaintext).map_err(crypto_err)
}

#[uniffi::export]
pub fn decrypt_blob_chunk(
    key_b64url: String,
    chunk_size: u32,
    total_size: u64,
    index: u32,
    is_last: bool,
    ciphertext: Vec<u8>,
) -> Result<Option<Vec<u8>>, FfiError> {
    let key = BlobKey::from_b64url(&key_b64url).map_err(inv)?;
    Ok(decrypt_chunk(
        &key,
        chunk_size,
        total_size,
        index,
        is_last,
        &ciphertext,
    ))
}

#[uniffi::export]
pub fn blob_merkle_root(leaves: Vec<Vec<u8>>) -> Vec<u8> {
    merkle_root(&leaves).to_vec()
}

#[uniffi::export]
pub fn blob_merkle_proof(leaves: Vec<Vec<u8>>, index: u32) -> Result<Vec<u8>, FfiError> {
    let proof = merkle_proof(&leaves, index as usize).map_err(inv)?;
    encode_merkle_proof(&proof).map_err(inv)
}

#[uniffi::export]
pub fn verify_blob_merkle_proof(
    leaf_bytes: Vec<u8>,
    proof_bytes: Vec<u8>,
    expected_root: Vec<u8>,
) -> bool {
    let Ok(root) = <[u8; 32]>::try_from(expected_root.as_slice()) else {
        return false;
    };
    let Some(proof) = decode_merkle_proof(&proof_bytes) else {
        return false;
    };
    verify_merkle_proof(&leaf_bytes, &proof, &root)
}

#[uniffi::export]
pub fn cidv1_raw_from_bytes(data: Vec<u8>) -> Vec<u8> {
    core_cidv1_raw_from_bytes(&data).to_vec()
}

#[uniffi::export]
pub fn cidv1_to_base32(cid_bytes: Vec<u8>) -> Result<String, FfiError> {
    let cid: [u8; CIDV1_RAW_LEN] = exact(&cid_bytes, "cid_bytes")?;
    Ok(core_cidv1_to_base32(&cid))
}

#[uniffi::export]
pub fn cidv1_from_base32(cid_str: String) -> Result<Vec<u8>, FfiError> {
    Ok(core_cidv1_from_base32(&cid_str).map_err(inv)?.to_vec())
}

#[uniffi::export]
pub fn cidv1_verify_bytes(cid_bytes: Vec<u8>, data: Vec<u8>) -> bool {
    core_cidv1_verify_bytes(&cid_bytes, &data)
}

#[uniffi::export]
pub fn encode_ap2f_frame(frame: FfiAp2fFrame) -> Result<Vec<u8>, FfiError> {
    let k = Ap2fKind::from_byte(frame.kind).ok_or_else(|| inv("invalid AP2F kind"))?;
    let tid: [u8; 16] = exact(&frame.transfer_id, "transfer_id")?;
    core_encode_ap2f_frame(&Ap2fFrame {
        kind: k,
        transfer_id: tid,
        index: frame.index,
        total: frame.total,
        target_peer: frame.target_peer,
        body: frame.body,
    })
    .map_err(inv)
}

#[uniffi::export]
pub fn decode_ap2f_frame(bytes: Vec<u8>) -> Option<FfiAp2fFrame> {
    let f = core_decode_ap2f_frame(&bytes)?;
    Some(FfiAp2fFrame {
        kind: f.kind as u8,
        transfer_id: f.transfer_id.to_vec(),
        index: f.index,
        total: f.total,
        target_peer: f.target_peer,
        body: f.body,
    })
}

#[uniffi::export]
pub fn validate_blob_url(url: String) -> bool {
    core_validate_blob_url(&url)
}

#[uniffi::export]
pub fn validate_blob_descriptor_json(
    bytes: Vec<u8>,
    max_size: u64,
    allow_url: bool,
) -> Option<String> {
    let desc = core_validate_blob_descriptor_json(&bytes, max_size, allow_url).ok()?;
    String::from_utf8(desc.encode_json().ok()?).ok()
}

#[uniffi::export]
pub fn canonical_manifest_cid(
    chunk_size: u32,
    total_size: u64,
    merkle_root_b64url: String,
    chunk_cids: Vec<String>,
) -> Result<String, FfiError> {
    core_canonical_manifest_cid(chunk_size, total_size, &merkle_root_b64url, &chunk_cids)
        .map_err(inv)
}

// ---------------------------------------------------------------------------
// Real-time SFrame media (RFC 9605 AES_256_GCM_SHA512_128)
// ---------------------------------------------------------------------------

#[derive(uniffi::Record)]
pub struct FfiSFrameKidParts {
    pub epoch: Vec<u8>,
    pub ratchet_step: u32,
    pub stream_slot: u8,
}

#[derive(uniffi::Record)]
pub struct FfiSFrameHeader {
    pub kid_hex: String,
    pub ctr_hex: String,
    pub encoded_len: u32,
}

#[derive(uniffi::Record)]
pub struct FfiDerivedSFrameKey {
    pub kid_hex: String,
    pub key: Vec<u8>,
    pub salt: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct FfiMediaRtcPolicy {
    pub allowed: bool,
    pub relay_only: bool,
}

#[uniffi::export]
pub fn ffi_sframe_make_kid(
    epoch: Vec<u8>,
    ratchet_step: u32,
    stream_slot: u8,
) -> Result<String, FfiError> {
    let ep: [u8; 4] = exact(&epoch, "epoch")?;
    Ok(format_u64_hex(
        make_sframe_kid(ep, ratchet_step, stream_slot).map_err(inv)?,
    ))
}

#[uniffi::export]
pub fn ffi_sframe_split_kid(kid_hex: String) -> Result<FfiSFrameKidParts, FfiError> {
    let kid = parse_u64_hex(&kid_hex).map_err(inv)?;
    let (ep, step, slot) = split_sframe_kid(kid);
    Ok(FfiSFrameKidParts {
        epoch: ep.to_vec(),
        ratchet_step: step,
        stream_slot: slot,
    })
}

#[uniffi::export]
pub fn ffi_sframe_encode_header(kid_hex: String, ctr_hex: String) -> Result<Vec<u8>, FfiError> {
    let kid = parse_u64_hex(&kid_hex).map_err(inv)?;
    let ctr = parse_u64_hex(&ctr_hex).map_err(inv)?;
    Ok(encode_sframe_header(kid, ctr))
}

#[uniffi::export]
pub fn ffi_sframe_decode_header(bytes: Vec<u8>) -> Option<FfiSFrameHeader> {
    let h = decode_sframe_header(&bytes)?;
    Some(FfiSFrameHeader {
        kid_hex: format_u64_hex(h.kid),
        ctr_hex: format_u64_hex(h.ctr),
        encoded_len: h.encoded_len as u32,
    })
}

#[derive(uniffi::Object)]
pub struct FfiMediaEpochKey {
    inner: Mutex<Option<MediaEpochKey>>,
}

#[uniffi::export]
impl FfiMediaEpochKey {
    pub fn epoch(&self) -> Result<Vec<u8>, FfiError> {
        with_ref(&self.inner, |k| Ok(k.epoch().to_vec()))
    }

    pub fn gen(&self) -> Result<u64, FfiError> {
        with_ref(&self.inner, |k| Ok(k.gen()))
    }

    pub fn sender_peer_id(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |k| Ok(k.sender_peer_id().to_string()))
    }

    pub fn derive_step_key(
        &self,
        ratchet_step: u32,
        stream_slot: u8,
    ) -> Result<FfiDerivedSFrameKey, FfiError> {
        with_ref(&self.inner, |k| {
            let d = k.derive_step_key(ratchet_step, stream_slot).map_err(inv)?;
            Ok(FfiDerivedSFrameKey {
                kid_hex: format_u64_hex(d.kid()),
                key: d.key().to_vec(),
                salt: d.salt().to_vec(),
            })
        })
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.inner)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

#[derive(uniffi::Object)]
pub struct FfiSFrameSender {
    inner: Mutex<Option<SFrameSender>>,
}

#[uniffi::export]
impl FfiSFrameSender {
    #[uniffi::constructor]
    pub fn new(epoch_key: Arc<FfiMediaEpochKey>, stream_slot: u8) -> Result<Arc<Self>, FfiError> {
        let kc = with_ref(&epoch_key.inner, |k| Ok(k.clone()))?;
        let s = SFrameSender::new(&kc, stream_slot).map_err(inv)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(s)),
        }))
    }

    #[uniffi::constructor]
    pub fn new_empty(stream_slot: u8) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Some(SFrameSender::new_empty(stream_slot))),
        })
    }

    pub fn is_active(&self) -> Result<bool, FfiError> {
        with_ref(&self.inner, |s| Ok(s.is_active()))
    }

    pub fn install_epoch(&self, epoch_key: Arc<FfiMediaEpochKey>) -> Result<String, FfiError> {
        let kc = with_ref(&epoch_key.inner, |k| Ok(k.clone()))?;
        with_mut(&self.inner, |s| {
            Ok(format_u64_hex(s.install_epoch(&kc).map_err(inv)?))
        })
    }

    pub fn ratchet_forward(&self) -> Result<String, FfiError> {
        with_mut(&self.inner, |s| {
            Ok(format_u64_hex(s.ratchet_forward().map_err(crypto_err)?))
        })
    }

    pub fn current_kid_hex(&self) -> Result<Option<String>, FfiError> {
        with_ref(&self.inner, |s| Ok(s.current_kid().map(format_u64_hex)))
    }

    pub fn ratchet_step(&self) -> Result<u32, FfiError> {
        with_ref(&self.inner, |s| Ok(s.ratchet_step()))
    }

    pub fn ctr_hex(&self) -> Result<String, FfiError> {
        with_ref(&self.inner, |s| Ok(format_u64_hex(s.ctr())))
    }

    pub fn clear(&self) -> Result<(), FfiError> {
        with_mut(&self.inner, |s| {
            s.clear();
            Ok(())
        })
    }

    pub fn seal(
        &self,
        frame: Vec<u8>,
        metadata: Vec<u8>,
        unencrypted_prefix_bytes: u32,
    ) -> Result<Vec<u8>, FfiError> {
        with_mut(&self.inner, |s| {
            s.seal(&frame, &metadata, unencrypted_prefix_bytes as usize)
                .map_err(crypto_err)
        })
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.inner)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}

#[derive(uniffi::Object)]
pub struct FfiSFrameReceiver {
    inner: Mutex<Option<SFrameReceiver>>,
}

#[uniffi::export]
impl FfiSFrameReceiver {
    #[uniffi::constructor]
    pub fn new(sender_peer_id: String) -> Result<Arc<Self>, FfiError> {
        let r = SFrameReceiver::new(sender_peer_id).map_err(inv)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(r)),
        }))
    }

    pub fn install_epoch(
        &self,
        epoch_key: Arc<FfiMediaEpochKey>,
        now_ms: u64,
        purge_prior: bool,
    ) -> Result<bool, FfiError> {
        let kc = with_ref(&epoch_key.inner, |k| Ok(k.clone()))?;
        with_mut(&self.inner, |r| {
            r.install_epoch(&kc, now_ms, purge_prior).map_err(inv)
        })
    }

    pub fn purge_prior_epochs(&self) -> Result<(), FfiError> {
        with_mut(&self.inner, |r| {
            r.purge_prior_epochs();
            Ok(())
        })
    }

    pub fn clear(&self) -> Result<(), FfiError> {
        with_mut(&self.inner, |r| {
            r.clear();
            Ok(())
        })
    }

    pub fn open(
        &self,
        now_ms: u64,
        frame: Vec<u8>,
        metadata: Vec<u8>,
        unencrypted_prefix_bytes: u32,
    ) -> Result<Option<Vec<u8>>, FfiError> {
        with_mut(&self.inner, |r| {
            Ok(r.open(now_ms, &frame, &metadata, unencrypted_prefix_bytes as usize))
        })
    }

    pub fn dispose(&self) {
        dispose_mutex(&self.inner);
    }

    pub fn is_disposed(&self) -> bool {
        is_disposed_mutex(&self.inner)
    }

    pub fn redacted_string(&self) -> String {
        "<redacted>".to_string()
    }
}
