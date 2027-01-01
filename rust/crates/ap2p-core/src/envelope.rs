use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::config::NamespaceConfig;
use crate::delegation::{verify_revocation_tombstone, RevocationTombstone};
use crate::derivations::{hkdf_sha256_32, is_valid_peer_id};
use crate::error::CoreError;
use crate::json_guard::{check_json_depth, DEFAULT_MAX_JSON_DEPTH};
use crate::padding::{pad, unpad};
use crate::replay::{split_iv, ReplayWindow, Sealer};

pub const ENVELOPE_VERSION: i64 = 1;
pub const PREFIX_BINARY_DC: u8 = 0x01;
pub const PREFIX_MAILBOX: u8 = 0x02;
pub const PREFIX_BINARY_DIRECT: u8 = 0x03;
pub const MIN_BINARY_FRAME_LEN: usize = 1 + 12 + 256 + 16; // 285 bytes

/// Wire representation of `{"v":1,"cn":"<b64>","iv":"<b64>","ct":"<b64>"}` (control)
/// or `{"v":1,"iv":"<b64>","ct":"<b64>"}` (data).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonEnvelope {
    pub v: i64,
    pub cn: Option<String>,
    pub iv: String,
    pub ct: String,
}

impl JsonEnvelope {
    /// Serializes with exact canonical key order `v`, optional `cn`, `iv`, `ct` and zero whitespace.
    pub fn to_json_string(&self) -> String {
        let mut map = Map::new();
        map.insert("v".to_string(), Value::from(self.v));
        if let Some(ref cn) = self.cn {
            map.insert("cn".to_string(), Value::from(cn.clone()));
        }
        map.insert("iv".to_string(), Value::from(self.iv.clone()));
        map.insert("ct".to_string(), Value::from(self.ct.clone()));
        serde_json::to_string(&Value::Object(map)).expect("envelope serialization cannot fail")
    }

    /// Strict parser requiring integer `v == 1`, optional 16-byte `cn`, and string `iv` / `ct`.
    pub fn from_json_str(text: &str) -> Option<Self> {
        if !check_json_depth(text.as_bytes(), DEFAULT_MAX_JSON_DEPTH) {
            return None;
        }
        let val: Value = serde_json::from_str(text).ok()?;
        Self::from_value(&val)
    }

    pub fn from_value(val: &Value) -> Option<Self> {
        let obj = val.as_object()?;
        let v = obj.get("v")?.as_i64()?;
        if v != ENVELOPE_VERSION {
            return None;
        }
        let cn = match obj.get("cn") {
            Some(cval) => {
                let s = cval.as_str()?.to_string();
                if STANDARD.decode(&s).ok()?.len() != 16 {
                    return None;
                }
                Some(s)
            }
            None => None,
        };
        let iv = obj.get("iv")?.as_str()?.to_string();
        let ct = obj.get("ct")?.as_str()?.to_string();
        if STANDARD.decode(&iv).ok()?.len() != 12 {
            return None;
        }
        if STANDARD.decode(&ct).ok()?.len() < 16 {
            return None;
        }
        Some(Self { v, cn, iv, ct })
    }
}

pub fn aes256gcm_seal(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte AES-256 key");
    let nonce = Nonce::from_slice(iv);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("AES-256-GCM encrypt cannot fail")
}

pub fn aes256gcm_open(
    key: &[u8; 32],
    iv: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    if ciphertext.len() < 16 {
        return None;
    }
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let nonce = Nonce::from_slice(iv);
    let pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()?;
    Some(Zeroizing::new(pt))
}

pub fn sig_aad(
    cfg: &NamespaceConfig,
    room_id: &str,
    from: &str,
    to: &str,
    conn_nonce: &[u8; 16],
) -> Vec<u8> {
    let mut aad = format!("{}|sig/v1|{room_id}|{from}|{to}", cfg.namespace()).into_bytes();
    aad.extend_from_slice(conn_nonce);
    aad
}

fn derive_ctrl_key(k_sig: &[u8; 32], conn_nonce: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    hkdf_sha256_32(k_sig, conn_nonce, b"room/ctrl-key/v1")
}

pub fn data_aad(cfg: &NamespaceConfig, room_id: &str, from: &str) -> Vec<u8> {
    format!("{}|data/v1|{room_id}|{from}", cfg.namespace()).into_bytes()
}

pub fn direct_data_aad(cfg: &NamespaceConfig, room_id: &str, from: &str, to: &str) -> Vec<u8> {
    format!("{}|ddata/v1|{room_id}|{from}|{to}", cfg.namespace()).into_bytes()
}

pub fn mailbox_aad(cfg: &NamespaceConfig, mailbox_room_id: &str) -> Vec<u8> {
    format!("{}|mbx/v1|{mailbox_room_id}", cfg.namespace()).into_bytes()
}

/// Seals a `/ws` unicast control JSON payload under a per-connection key derived from
/// `(K_sig(from), conn_nonce)` with universal padding.
pub fn seal_control(
    cfg: &NamespaceConfig,
    room_id: &str,
    from: &str,
    to: &str,
    k_sig: &[u8; 32],
    sealer: &mut Sealer,
    inner_json: &str,
) -> Result<JsonEnvelope, CoreError> {
    let cn = *sealer.conn_nonce();
    let iv = sealer.next_iv()?;
    let k_ctrl = derive_ctrl_key(k_sig, &cn);
    let aad = sig_aad(cfg, room_id, from, to, &cn);
    let padded = Zeroizing::new(pad(inner_json.as_bytes()));
    let ct = aes256gcm_seal(&k_ctrl, &iv, &aad, &padded);
    Ok(JsonEnvelope {
        v: ENVELOPE_VERSION,
        cn: Some(STANDARD.encode(cn)),
        iv: STANDARD.encode(iv),
        ct: STANDARD.encode(ct),
    })
}

/// Opens a `/ws` unicast control envelope with replay-window check (committed strictly post-AEAD).
#[allow(clippy::too_many_arguments)]
pub fn open_control(
    cfg: &NamespaceConfig,
    room_id: &str,
    from: &str,
    to: &str,
    k_sig: &[u8; 32],
    env: &JsonEnvelope,
    replay: &mut ReplayWindow,
    max_json_depth: usize,
) -> Option<Value> {
    if env.v != ENVELOPE_VERSION || !is_valid_peer_id(from) || !is_valid_peer_id(to) {
        return None;
    }
    let cn_str = env.cn.as_deref()?;
    let cn_bytes = STANDARD.decode(cn_str).ok()?;
    let cn: [u8; 16] = cn_bytes.try_into().ok()?;
    let iv_bytes = STANDARD.decode(&env.iv).ok()?;
    let iv: [u8; 12] = iv_bytes.try_into().ok()?;
    let (epoch, counter) = split_iv(&iv);
    if !replay.check_conn(cn, epoch, counter) {
        return None;
    }
    let ct = STANDARD.decode(&env.ct).ok()?;
    let k_ctrl = derive_ctrl_key(k_sig, &cn);
    let aad = sig_aad(cfg, room_id, from, to, &cn);
    let padded = aes256gcm_open(&k_ctrl, &iv, &aad, &ct)?;
    let plain = Zeroizing::new(unpad(&padded)?);
    if !check_json_depth(&plain, max_json_depth) {
        return None;
    }
    let val: Value = serde_json::from_slice(&plain).ok()?;
    if !val.is_object() {
        return None;
    }
    replay.commit_conn(cn, epoch, counter);
    Some(val)
}

fn is_valid_mailbox_inner(cfg: &NamespaceConfig, val: &Value) -> bool {
    match val.get("kind").and_then(Value::as_str) {
        Some("msg" | "bin") => true,
        Some("revoke") => val
            .get("tombstone")
            .and_then(RevocationTombstone::from_value)
            .is_some_and(|t| verify_revocation_tombstone(cfg, &t).is_some()),
        _ => false,
    }
}

/// Seals a `0x02` at-rest mailbox blob with universal padding and caller-supplied random IV.
pub fn seal_mailbox_blob(
    cfg: &NamespaceConfig,
    mailbox_room_id: &str,
    k_mbx: &[u8; 32],
    random_iv: &[u8; 12],
    inner_json: &str,
) -> Result<Vec<u8>, CoreError> {
    if !check_json_depth(inner_json.as_bytes(), DEFAULT_MAX_JSON_DEPTH) {
        return Err(CoreError::PayloadTooLarge);
    }
    let val: Value =
        serde_json::from_str(inner_json).map_err(|_| CoreError::CryptoFailure("invalid json"))?;
    if !is_valid_mailbox_inner(cfg, &val) {
        return Err(CoreError::CryptoFailure(
            "mailbox allows only msg, bin, or verified revoke inner kinds",
        ));
    }
    let aad = mailbox_aad(cfg, mailbox_room_id);
    let padded = Zeroizing::new(pad(inner_json.as_bytes()));
    let ct = aes256gcm_seal(k_mbx, random_iv, &aad, &padded);
    let mut out = Vec::with_capacity(1 + 12 + ct.len());
    out.push(PREFIX_MAILBOX);
    out.extend_from_slice(random_iv);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens a `0x02` mailbox blob, accepting only `msg`, `bin`, or cryptographically verified `revoke`.
pub fn open_mailbox_blob(
    cfg: &NamespaceConfig,
    mailbox_room_id: &str,
    k_mbx: &[u8; 32],
    blob: &[u8],
    max_json_depth: usize,
) -> Option<Value> {
    if blob.len() < MIN_BINARY_FRAME_LEN || blob[0] != PREFIX_MAILBOX {
        return None;
    }
    let iv: [u8; 12] = blob[1..13].try_into().ok()?;
    let aad = mailbox_aad(cfg, mailbox_room_id);
    let padded = aes256gcm_open(k_mbx, &iv, &aad, &blob[13..])?;
    let plain = Zeroizing::new(unpad(&padded)?);
    if !check_json_depth(&plain, max_json_depth) {
        return None;
    }
    let val: Value = serde_json::from_slice(&plain).ok()?;
    if !is_valid_mailbox_inner(cfg, &val) {
        return None;
    }
    Some(val)
}

/// Decodes a standard-base64 string of exact byte length `N`.
pub fn decode_b64_exact<const N: usize>(s: &str) -> Option<[u8; N]> {
    let bytes = STANDARD.decode(s).ok()?;
    bytes.try_into().ok()
}
