use core::fmt;
use std::collections::{BTreeMap, VecDeque};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::NamespaceConfig;
use crate::derivations::{hkdf_sha256_32, is_valid_peer_id};
use crate::envelope::{
    aes256gcm_open, aes256gcm_seal, data_aad, direct_data_aad, JsonEnvelope, ENVELOPE_VERSION,
    MIN_BINARY_FRAME_LEN, PREFIX_BINARY_DC, PREFIX_BINARY_DIRECT,
};
use crate::error::CoreError;
use crate::identity::SkeyIdentitySig;
use crate::padding::{pad, unpad};
use crate::pq::{
    ed25519_public, ed25519_sign, ed25519_verify, xwing_decaps, xwing_encaps_from_seed,
    xwing_public, EntropySource, ED25519_PUB_LEN, ED25519_SIG_LEN, XWING_CT_LEN, XWING_PUB_LEN,
};
use crate::replay::{join_iv, split_iv};
use crate::transcript::transcript_hash;

pub const SENDER_KEY_MAX_SKIP: u32 = 4096;
pub const SENDER_KEY_WINDOW: usize = 64;
pub const MAX_BINARY_DC_PAYLOAD: usize = 16_000;
const MAX_RETIRED_SKEY_EPOCHS: usize = 32;

type HmacSha256 = Hmac<Sha256>;

fn hmac_step(chain_key: &[u8; 32], label: u8) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(chain_key).expect("HMAC key");
    mac.update(&[label]);
    let out = mac.finalize().into_bytes();
    let mut res = Zeroizing::new([0u8; 32]);
    res.copy_from_slice(&out);
    res
}

fn step_chain(ck: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mk = hmac_step(ck, 0x01);
    let next_ck = hmac_step(ck, 0x02);
    (mk, next_ck)
}

#[allow(clippy::too_many_arguments)]
fn skey_wrap_aad(
    cfg: &NamespaceConfig,
    room_id: &str,
    from: &str,
    to: &str,
    epoch: &[u8; 4],
    gen: u64,
    counter: u32,
    spk: &[u8; 32],
) -> Vec<u8> {
    let mut aad = format!("{}|skey/v1|{room_id}|{from}|{to}", cfg.namespace()).into_bytes();
    aad.extend_from_slice(epoch);
    aad.extend_from_slice(&gen.to_be_bytes());
    aad.extend_from_slice(&counter.to_be_bytes());
    aad.extend_from_slice(spk);
    aad
}

#[allow(clippy::too_many_arguments)]
fn dskey_wrap_aad(
    cfg: &NamespaceConfig,
    room_id: &str,
    from: &str,
    to: &str,
    epoch: &[u8; 4],
    gen: u64,
    counter: u32,
    spk: &[u8; 32],
) -> Vec<u8> {
    let mut aad = format!("{}|dskey/v1|{room_id}|{from}|{to}", cfg.namespace()).into_bytes();
    aad.extend_from_slice(epoch);
    aad.extend_from_slice(&gen.to_be_bytes());
    aad.extend_from_slice(&counter.to_be_bytes());
    aad.extend_from_slice(spk);
    aad
}

fn data_sig_digest(
    cfg: &NamespaceConfig,
    room_id: &str,
    from: &str,
    iv: &[u8; 12],
    inner_bytes: &[u8],
) -> [u8; 32] {
    transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"room/data-sig/v1",
        room_id.as_bytes(),
        from.as_bytes(),
        iv,
        inner_bytes,
    ])
}

fn direct_data_sig_digest(
    cfg: &NamespaceConfig,
    room_id: &str,
    from: &str,
    to: &str,
    iv: &[u8; 12],
    inner_bytes: &[u8],
) -> [u8; 32] {
    transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"room/ddata-sig/v1",
        room_id.as_bytes(),
        from.as_bytes(),
        to.as_bytes(),
        iv,
        inner_bytes,
    ])
}

/// Ephemeral per-connection X-Wing receiver keypair announced in `hello.rk`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EphemeralRoomKem {
    seed: [u8; 32],
    #[zeroize(skip)]
    pub_key: [u8; XWING_PUB_LEN],
}

impl EphemeralRoomKem {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let pub_key = xwing_public(&seed);
        Self { seed, pub_key }
    }

    pub fn generate(rng: &mut dyn EntropySource) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut seed[..]);
        Self::from_seed(*seed)
    }

    pub fn public_bytes(&self) -> &[u8; XWING_PUB_LEN] {
        &self.pub_key
    }

    pub fn public_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.pub_key)
    }

    pub fn decaps(&self, ct: &[u8; XWING_CT_LEN]) -> Option<Zeroizing<[u8; 32]>> {
        xwing_decaps(&self.seed, ct)
    }
}

impl fmt::Debug for EphemeralRoomKem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralRoomKem")
            .field("seed", &"<redacted>")
            .field("pub_len", &self.pub_key.len())
            .finish()
    }
}

/// Wire payload of an inner `skey` control message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkeyMessage {
    pub kind: String,
    pub epoch: String,
    pub gen: u64,
    pub counter: u32,
    pub spk: String,
    pub kem_ct: String,
    pub wrapped_ck: String,
    pub id_sig: Option<SkeyIdentitySig>,
    pub purge_prior: bool,
}

impl Serialize for SkeyMessage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = 7 + usize::from(self.id_sig.is_some()) + usize::from(self.purge_prior);
        let mut s = serializer.serialize_struct("SkeyMessage", len)?;
        s.serialize_field("kind", &self.kind)?;
        s.serialize_field("epoch", &self.epoch)?;
        s.serialize_field("gen", &self.gen)?;
        s.serialize_field("counter", &self.counter)?;
        s.serialize_field("spk", &self.spk)?;
        s.serialize_field("kem_ct", &self.kem_ct)?;
        s.serialize_field("wrapped_ck", &self.wrapped_ck)?;
        if let Some(ref sig) = self.id_sig {
            s.serialize_field("id_sig", sig)?;
        }
        if self.purge_prior {
            s.serialize_field("purge_prior", &true)?;
        }
        s.end()
    }
}

impl<'de> Deserialize<'de> for SkeyMessage {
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
        let gen = o
            .get("gen")
            .and_then(Value::as_u64)
            .ok_or_else(|| serde::de::Error::custom("missing gen"))?;
        let counter_raw = o
            .get("counter")
            .and_then(Value::as_u64)
            .ok_or_else(|| serde::de::Error::custom("missing counter"))?;
        let counter =
            u32::try_from(counter_raw).map_err(|_| serde::de::Error::custom("invalid counter"))?;
        let id_sig = match o.get("id_sig") {
            None | Some(Value::Null) => None,
            Some(sv) => Some(
                SkeyIdentitySig::deserialize(sv)
                    .map_err(|_| serde::de::Error::custom("invalid id_sig"))?,
            ),
        };
        let purge_prior = match o.get("purge_prior") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            _ => return Err(serde::de::Error::custom("purge_prior must be a bool")),
        };
        Ok(Self {
            kind: req_str("kind")?,
            epoch: req_str("epoch")?,
            gen,
            counter,
            spk: req_str("spk")?,
            kem_ct: req_str("kem_ct")?,
            wrapped_ck: req_str("wrapped_ck")?,
            id_sig,
            purge_prior,
        })
    }
}

/// Sender's forward-secret room Sender Key state for one epoch.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OutboundSenderKey {
    epoch: [u8; 4],
    #[zeroize(skip)]
    gen: u64,
    counter: u32,
    ck: [u8; 32],
    media_secret: [u8; 32],
    ssk: [u8; 32],
    #[zeroize(skip)]
    spk: [u8; ED25519_PUB_LEN],
    #[zeroize(skip)]
    created_at_ms: u64,
    #[zeroize(skip)]
    frames_sent: u32,
}

impl OutboundSenderKey {
    pub fn from_parts_with_gen(
        epoch: [u8; 4],
        gen: u64,
        ck: [u8; 32],
        ssk: [u8; 32],
        created_at_ms: u64,
    ) -> Self {
        let spk = ed25519_public(&ssk);
        let media_secret = *hmac_step(&ck, 0x03);
        Self {
            epoch,
            gen: gen.max(1),
            counter: 0,
            ck,
            media_secret,
            ssk,
            spk,
            created_at_ms,
            frames_sent: 0,
        }
    }

    pub fn from_parts(epoch: [u8; 4], ck: [u8; 32], ssk: [u8; 32], created_at_ms: u64) -> Self {
        Self::from_parts_with_gen(epoch, 1, ck, ssk, created_at_ms)
    }

    pub fn generate_with_gen(gen: u64, now_ms: u64, rng: &mut dyn EntropySource) -> Self {
        let mut epoch = [0u8; 4];
        rng.fill_bytes(&mut epoch);
        let mut ck = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut ck[..]);
        let mut ssk = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut ssk[..]);
        Self::from_parts_with_gen(epoch, gen, *ck, *ssk, now_ms)
    }

    pub fn generate(now_ms: u64, rng: &mut dyn EntropySource) -> Self {
        Self::generate_with_gen(1, now_ms, rng)
    }

    pub fn epoch(&self) -> [u8; 4] {
        self.epoch
    }

    pub fn gen(&self) -> u64 {
        self.gen
    }

    pub fn counter(&self) -> u32 {
        self.counter
    }

    pub fn spk(&self) -> &[u8; ED25519_PUB_LEN] {
        &self.spk
    }

    pub fn media_secret(&self) -> &[u8; 32] {
        &self.media_secret
    }

    pub fn needs_rotation(&self, now_ms: u64, max_frames: u32, max_age_ms: u64) -> bool {
        self.frames_sent >= max_frames
            || now_ms.saturating_sub(self.created_at_ms) >= max_age_ms
            || self.counter >= u32::MAX - 1
    }

    /// Encapsulates the current `(epoch, counter, ck, spk)` to a peer's `hello.rk`.
    #[allow(clippy::too_many_arguments)]
    pub fn wrap_for_peer_with_seed(
        &self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        their_rk: &[u8; XWING_PUB_LEN],
        encap_seed: &[u8; 64],
        wrap_iv: &[u8; 12],
    ) -> Result<SkeyMessage, CoreError> {
        if !is_valid_peer_id(from) || !is_valid_peer_id(to) {
            return Err(CoreError::InvalidPeerId);
        }
        let (kem_ct, kem_ss) = xwing_encaps_from_seed(their_rk, encap_seed)
            .ok_or(CoreError::CryptoFailure("invalid peer X-Wing key"))?;
        let wrap_key = hkdf_sha256_32(
            &kem_ss[..],
            cfg.namespace().as_bytes(),
            b"room/skey-wrap/v1",
        );
        let aad = skey_wrap_aad(
            cfg,
            room_id,
            from,
            to,
            &self.epoch,
            self.gen,
            self.counter,
            &self.spk,
        );
        let ct = aes256gcm_seal(&wrap_key, wrap_iv, &aad, &self.ck);
        let mut wrapped = Vec::with_capacity(12 + ct.len());
        wrapped.extend_from_slice(wrap_iv);
        wrapped.extend_from_slice(&ct);
        Ok(SkeyMessage {
            kind: "skey".to_string(),
            epoch: STANDARD.encode(self.epoch),
            gen: self.gen,
            counter: self.counter,
            spk: URL_SAFE_NO_PAD.encode(self.spk),
            kem_ct: STANDARD.encode(kem_ct),
            wrapped_ck: STANDARD.encode(wrapped),
            id_sig: None,
            purge_prior: false,
        })
    }

    pub fn wrap_for_peer(
        &self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        their_rk: &[u8; XWING_PUB_LEN],
        rng: &mut dyn EntropySource,
    ) -> Result<SkeyMessage, CoreError> {
        let mut encap_seed = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut encap_seed[..]);
        let mut wrap_iv = [0u8; 12];
        rng.fill_bytes(&mut wrap_iv);
        self.wrap_for_peer_with_seed(cfg, room_id, from, to, their_rk, &encap_seed, &wrap_iv)
    }

    /// Encapsulates a dedicated pairwise direct Sender Key (`kind: "dskey"`) to one peer's `hello.rk`.
    #[allow(clippy::too_many_arguments)]
    pub fn wrap_direct_for_peer_with_seed(
        &self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        their_rk: &[u8; XWING_PUB_LEN],
        encap_seed: &[u8; 64],
        wrap_iv: &[u8; 12],
    ) -> Result<SkeyMessage, CoreError> {
        if !is_valid_peer_id(from) || !is_valid_peer_id(to) {
            return Err(CoreError::InvalidPeerId);
        }
        let (kem_ct, kem_ss) = xwing_encaps_from_seed(their_rk, encap_seed)
            .ok_or(CoreError::CryptoFailure("invalid peer X-Wing key"))?;
        let wrap_key = hkdf_sha256_32(
            &kem_ss[..],
            cfg.namespace().as_bytes(),
            b"room/dskey-wrap/v1",
        );
        let aad = dskey_wrap_aad(
            cfg,
            room_id,
            from,
            to,
            &self.epoch,
            self.gen,
            self.counter,
            &self.spk,
        );
        let ct = aes256gcm_seal(&wrap_key, wrap_iv, &aad, &self.ck);
        let mut wrapped = Vec::with_capacity(12 + ct.len());
        wrapped.extend_from_slice(wrap_iv);
        wrapped.extend_from_slice(&ct);
        Ok(SkeyMessage {
            kind: "dskey".to_string(),
            epoch: STANDARD.encode(self.epoch),
            gen: self.gen,
            counter: self.counter,
            spk: URL_SAFE_NO_PAD.encode(self.spk),
            kem_ct: STANDARD.encode(kem_ct),
            wrapped_ck: STANDARD.encode(wrapped),
            id_sig: None,
            purge_prior: false,
        })
    }

    pub fn wrap_direct_for_peer(
        &self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        their_rk: &[u8; XWING_PUB_LEN],
        rng: &mut dyn EntropySource,
    ) -> Result<SkeyMessage, CoreError> {
        let mut encap_seed = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut encap_seed[..]);
        let mut wrap_iv = [0u8; 12];
        rng.fill_bytes(&mut wrap_iv);
        self.wrap_direct_for_peer_with_seed(cfg, room_id, from, to, their_rk, &encap_seed, &wrap_iv)
    }

    fn take_message_key(&mut self) -> Result<([u8; 12], Zeroizing<[u8; 32]>), CoreError> {
        if self.counter >= u32::MAX - 1 {
            return Err(CoreError::CounterOverflow);
        }
        let iv = join_iv(self.epoch, u64::from(self.counter));
        let (mk, next_ck) = step_chain(&self.ck);
        self.ck.zeroize();
        self.ck.copy_from_slice(&next_ck[..]);
        self.counter += 1;
        self.frames_sent += 1;
        Ok((iv, mk))
    }

    /// Signs `inner_json`, pads `sig64 || inner_json`, and seals as a canonical JSON envelope.
    pub fn seal_data_json(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        inner_json: &str,
    ) -> Result<JsonEnvelope, CoreError> {
        let (iv, mk) = self.take_message_key()?;
        let inner_bytes = inner_json.as_bytes();
        let digest = data_sig_digest(cfg, room_id, from, &iv, inner_bytes);
        let sig = ed25519_sign(&self.ssk, &digest);
        let mut signed = Zeroizing::new(Vec::with_capacity(ED25519_SIG_LEN + inner_bytes.len()));
        signed.extend_from_slice(&sig);
        signed.extend_from_slice(inner_bytes);
        let padded = Zeroizing::new(pad(&signed));
        let aad = data_aad(cfg, room_id, from);
        let ct = aes256gcm_seal(&mk, &iv, &aad, &padded);
        Ok(JsonEnvelope {
            v: ENVELOPE_VERSION,
            cn: None,
            iv: STANDARD.encode(iv),
            ct: STANDARD.encode(ct),
        })
    }

    /// Signs raw bytes (<= 16,000 B), pads `sig64 || payload`, and seals as `0x01 || iv || ct||tag`.
    pub fn seal_data_binary(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        if payload.len() > MAX_BINARY_DC_PAYLOAD {
            return Err(CoreError::PayloadTooLarge);
        }
        let (iv, mk) = self.take_message_key()?;
        let digest = data_sig_digest(cfg, room_id, from, &iv, payload);
        let sig = ed25519_sign(&self.ssk, &digest);
        let mut signed = Zeroizing::new(Vec::with_capacity(ED25519_SIG_LEN + payload.len()));
        signed.extend_from_slice(&sig);
        signed.extend_from_slice(payload);
        let padded = Zeroizing::new(pad(&signed));
        let aad = data_aad(cfg, room_id, from);
        let ct = aes256gcm_seal(&mk, &iv, &aad, &padded);
        let mut out = Vec::with_capacity(1 + 12 + ct.len());
        out.push(PREFIX_BINARY_DC);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Signs and seals a pairwise direct JSON frame bound strictly to `(from, to)`.
    pub fn seal_direct_json(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        inner_json: &str,
    ) -> Result<JsonEnvelope, CoreError> {
        let (iv, mk) = self.take_message_key()?;
        let inner_bytes = inner_json.as_bytes();
        let digest = direct_data_sig_digest(cfg, room_id, from, to, &iv, inner_bytes);
        let sig = ed25519_sign(&self.ssk, &digest);
        let mut signed = Zeroizing::new(Vec::with_capacity(ED25519_SIG_LEN + inner_bytes.len()));
        signed.extend_from_slice(&sig);
        signed.extend_from_slice(inner_bytes);
        let padded = Zeroizing::new(pad(&signed));
        let aad = direct_data_aad(cfg, room_id, from, to);
        let ct = aes256gcm_seal(&mk, &iv, &aad, &padded);
        Ok(JsonEnvelope {
            v: ENVELOPE_VERSION,
            cn: None,
            iv: STANDARD.encode(iv),
            ct: STANDARD.encode(ct),
        })
    }

    /// Signs and seals a pairwise direct binary frame (`0x03 || iv || ct||tag`) bound strictly to `(from, to)`.
    pub fn seal_direct_binary(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        if payload.len() > MAX_BINARY_DC_PAYLOAD {
            return Err(CoreError::PayloadTooLarge);
        }
        let (iv, mk) = self.take_message_key()?;
        let digest = direct_data_sig_digest(cfg, room_id, from, to, &iv, payload);
        let sig = ed25519_sign(&self.ssk, &digest);
        let mut signed = Zeroizing::new(Vec::with_capacity(ED25519_SIG_LEN + payload.len()));
        signed.extend_from_slice(&sig);
        signed.extend_from_slice(payload);
        let padded = Zeroizing::new(pad(&signed));
        let aad = direct_data_aad(cfg, room_id, from, to);
        let ct = aes256gcm_seal(&mk, &iv, &aad, &padded);
        let mut out = Vec::with_capacity(1 + 12 + ct.len());
        out.push(PREFIX_BINARY_DIRECT);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

impl fmt::Debug for OutboundSenderKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundSenderKey")
            .field("epoch", &STANDARD.encode(self.epoch))
            .field("counter", &self.counter)
            .field("ck", &"<redacted>")
            .field("ssk", &"<redacted>")
            .finish()
    }
}

/// Unwraps a received `skey` control message using our ephemeral X-Wing keypair.
pub fn unwrap_skey(
    cfg: &NamespaceConfig,
    room_id: &str,
    from: &str,
    to: &str,
    our_kem: &EphemeralRoomKem,
    msg: &SkeyMessage,
) -> Option<InboundSenderKey> {
    if msg.kind != "skey" || msg.gen == 0 || !is_valid_peer_id(from) || !is_valid_peer_id(to) {
        return None;
    }
    let epoch: [u8; 4] = STANDARD.decode(&msg.epoch).ok()?.try_into().ok()?;
    let spk: [u8; ED25519_PUB_LEN] = URL_SAFE_NO_PAD.decode(&msg.spk).ok()?.try_into().ok()?;
    let kem_ct: [u8; XWING_CT_LEN] = STANDARD.decode(&msg.kem_ct).ok()?.try_into().ok()?;
    let wrapped = STANDARD.decode(&msg.wrapped_ck).ok()?;
    if wrapped.len() != 12 + 32 + 16 {
        return None;
    }
    let wrap_iv: [u8; 12] = wrapped[..12].try_into().ok()?;
    let kem_ss = our_kem.decaps(&kem_ct)?;
    let wrap_key = hkdf_sha256_32(
        &kem_ss[..],
        cfg.namespace().as_bytes(),
        b"room/skey-wrap/v1",
    );
    let aad = skey_wrap_aad(cfg, room_id, from, to, &epoch, msg.gen, msg.counter, &spk);
    let ck_vec = aes256gcm_open(&wrap_key, &wrap_iv, &aad, &wrapped[12..])?;
    let mut ck = Zeroizing::new([0u8; 32]);
    if ck_vec.len() != 32 {
        return None;
    }
    ck.copy_from_slice(&ck_vec);
    Some(InboundSenderKey::new_with_gen(
        epoch,
        msg.gen,
        msg.counter,
        *ck,
        spk,
    ))
}

/// Unwraps a received pairwise direct `dskey` control message using our ephemeral X-Wing keypair.
pub fn unwrap_direct_skey(
    cfg: &NamespaceConfig,
    room_id: &str,
    from: &str,
    to: &str,
    our_kem: &EphemeralRoomKem,
    msg: &SkeyMessage,
) -> Option<InboundSenderKey> {
    if msg.kind != "dskey" || msg.gen == 0 || !is_valid_peer_id(from) || !is_valid_peer_id(to) {
        return None;
    }
    let epoch: [u8; 4] = STANDARD.decode(&msg.epoch).ok()?.try_into().ok()?;
    let spk: [u8; ED25519_PUB_LEN] = URL_SAFE_NO_PAD.decode(&msg.spk).ok()?.try_into().ok()?;
    let kem_ct: [u8; XWING_CT_LEN] = STANDARD.decode(&msg.kem_ct).ok()?.try_into().ok()?;
    let wrapped = STANDARD.decode(&msg.wrapped_ck).ok()?;
    if wrapped.len() != 12 + 32 + 16 {
        return None;
    }
    let wrap_iv: [u8; 12] = wrapped[..12].try_into().ok()?;
    let kem_ss = our_kem.decaps(&kem_ct)?;
    let wrap_key = hkdf_sha256_32(
        &kem_ss[..],
        cfg.namespace().as_bytes(),
        b"room/dskey-wrap/v1",
    );
    let aad = dskey_wrap_aad(cfg, room_id, from, to, &epoch, msg.gen, msg.counter, &spk);
    let ck_vec = aes256gcm_open(&wrap_key, &wrap_iv, &aad, &wrapped[12..])?;
    let mut ck = Zeroizing::new([0u8; 32]);
    if ck_vec.len() != 32 {
        return None;
    }
    ck.copy_from_slice(&ck_vec);
    Some(InboundSenderKey::new_with_gen(
        epoch,
        msg.gen,
        msg.counter,
        *ck,
        spk,
    ))
}

/// Receiver state for one peer's forward-secret Sender Key epochs.
pub struct InboundSenderKey {
    epoch: [u8; 4],
    gen: u64,
    next_counter: u32,
    ck: Zeroizing<[u8; 32]>,
    media_secret: Option<Zeroizing<[u8; 32]>>,
    spk: [u8; ED25519_PUB_LEN],
    skipped_mks: BTreeMap<u32, Zeroizing<[u8; 32]>>,
    retired_epochs: VecDeque<[u8; 4]>,
}

impl Drop for InboundSenderKey {
    fn drop(&mut self) {
        self.skipped_mks.clear();
        if let Some(ref mut ms) = self.media_secret {
            ms.zeroize();
        }
        self.media_secret = None;
    }
}

impl fmt::Debug for InboundSenderKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundSenderKey")
            .field("epoch", &STANDARD.encode(self.epoch))
            .field("next_counter", &self.next_counter)
            .field("ck", &"<redacted>")
            .field("skipped_count", &self.skipped_mks.len())
            .finish()
    }
}

impl InboundSenderKey {
    pub fn new_with_gen(
        epoch: [u8; 4],
        gen: u64,
        counter: u32,
        ck: [u8; 32],
        spk: [u8; ED25519_PUB_LEN],
    ) -> Self {
        let media_secret = if counter == 0 {
            Some(hmac_step(&ck, 0x03))
        } else {
            None
        };
        Self {
            epoch,
            gen,
            next_counter: counter,
            ck: Zeroizing::new(ck),
            media_secret,
            spk,
            skipped_mks: BTreeMap::new(),
            retired_epochs: VecDeque::new(),
        }
    }

    pub fn new(epoch: [u8; 4], counter: u32, ck: [u8; 32], spk: [u8; ED25519_PUB_LEN]) -> Self {
        Self::new_with_gen(epoch, 1, counter, ck, spk)
    }

    pub fn epoch(&self) -> [u8; 4] {
        self.epoch
    }

    pub fn gen(&self) -> u64 {
        self.gen
    }

    pub fn spk(&self) -> &[u8; ED25519_PUB_LEN] {
        &self.spk
    }

    pub fn media_secret(&self) -> Option<&[u8; 32]> {
        self.media_secret.as_deref()
    }

    pub fn retired_epochs(&self) -> &VecDeque<[u8; 4]> {
        &self.retired_epochs
    }

    pub fn with_retired_epochs(mut self, retired: VecDeque<[u8; 4]>) -> Self {
        self.retired_epochs = retired;
        self
    }

    /// Replaces the current epoch on rotation; requires strictly higher `gen` and rejects retired epochs.
    pub fn install_update(&mut self, incoming: InboundSenderKey) -> bool {
        if incoming.gen <= self.gen || incoming.epoch == self.epoch {
            return false;
        }
        if self.retired_epochs.contains(&incoming.epoch) {
            return false;
        }
        if self.retired_epochs.len() >= MAX_RETIRED_SKEY_EPOCHS {
            self.retired_epochs.pop_front();
        }
        self.retired_epochs.push_back(self.epoch);
        self.epoch = incoming.epoch;
        self.gen = incoming.gen;
        self.next_counter = incoming.next_counter;
        self.ck.zeroize();
        self.ck.copy_from_slice(&incoming.ck[..]);
        if let Some(ref mut ms) = self.media_secret {
            ms.zeroize();
        }
        self.media_secret = incoming.media_secret.as_ref().map(|ms| Zeroizing::new(**ms));
        self.spk = incoming.spk;
        self.skipped_mks.clear();
        true
    }

    fn open_with_ratchet(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        iv: &[u8; 12],
        ct: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        let (epoch, counter64) = split_iv(iv);
        if epoch != self.epoch {
            return None;
        }
        let counter = u32::try_from(counter64).ok()?;
        let aad = data_aad(cfg, room_id, from);

        // Case 1: out-of-order key already cached in sliding window.
        if let Some(mk) = self.skipped_mks.get(&counter) {
            let padded = aes256gcm_open(mk, iv, &aad, ct)?;
            let unpadded = Zeroizing::new(unpad(&padded)?);
            if unpadded.len() < ED25519_SIG_LEN {
                return None;
            }
            let sig: [u8; ED25519_SIG_LEN] = unpadded[..ED25519_SIG_LEN].try_into().ok()?;
            let inner = &unpadded[ED25519_SIG_LEN..];
            let digest = data_sig_digest(cfg, room_id, from, iv, inner);
            if !ed25519_verify(&self.spk, &digest, &sig) {
                return None;
            }
            let mut removed = self.skipped_mks.remove(&counter);
            if let Some(ref mut k) = removed {
                k.zeroize();
            }
            return Some(Zeroizing::new(inner.to_vec()));
        }

        // Case 2: already seen / expired.
        if counter < self.next_counter {
            return None;
        }

        let gap = counter - self.next_counter;
        if gap > SENDER_KEY_MAX_SKIP {
            return None;
        }

        // Compute candidate key & skipped keys on a temporary copy so auth failure mutates nothing.
        let mut temp_ck = Zeroizing::new(*self.ck);
        let mut new_skipped: Vec<(u32, Zeroizing<[u8; 32]>)> = Vec::new();
        for idx in self.next_counter..counter {
            let (mk, next_ck) = step_chain(&temp_ck);
            temp_ck.copy_from_slice(&next_ck[..]);
            if counter - idx <= SENDER_KEY_WINDOW as u32 {
                new_skipped.push((idx, mk));
            }
        }
        let (target_mk, after_ck) = step_chain(&temp_ck);

        let padded = aes256gcm_open(&target_mk, iv, &aad, ct)?;
        let unpadded = Zeroizing::new(unpad(&padded)?);
        if unpadded.len() < ED25519_SIG_LEN {
            return None;
        }
        let sig: [u8; ED25519_SIG_LEN] = unpadded[..ED25519_SIG_LEN].try_into().ok()?;
        let inner = &unpadded[ED25519_SIG_LEN..];
        let digest = data_sig_digest(cfg, room_id, from, iv, inner);
        if !ed25519_verify(&self.spk, &digest, &sig) {
            return None;
        }

        // Commit ratchet strictly after AEAD + unpad + Ed25519 inner signature verify.
        self.ck.copy_from_slice(&after_ck[..]);
        self.next_counter = counter.checked_add(1)?;
        for (idx, mk) in new_skipped {
            self.skipped_mks.insert(idx, mk);
        }
        while self.skipped_mks.len() > SENDER_KEY_WINDOW {
            if let Some((&oldest, _)) = self.skipped_mks.iter().next() {
                if let Some(mut k) = self.skipped_mks.remove(&oldest) {
                    k.zeroize();
                }
            }
        }

        Some(Zeroizing::new(inner.to_vec()))
    }

    pub fn open_data_json(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        env: &JsonEnvelope,
    ) -> Option<Zeroizing<Vec<u8>>> {
        if env.v != ENVELOPE_VERSION || !is_valid_peer_id(from) {
            return None;
        }
        let iv: [u8; 12] = STANDARD.decode(&env.iv).ok()?.try_into().ok()?;
        let ct = STANDARD.decode(&env.ct).ok()?;
        self.open_with_ratchet(cfg, room_id, from, &iv, &ct)
    }

    pub fn open_data_binary(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        frame: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        if frame.len() < MIN_BINARY_FRAME_LEN
            || frame[0] != PREFIX_BINARY_DC
            || !is_valid_peer_id(from)
        {
            return None;
        }
        let iv: [u8; 12] = frame[1..13].try_into().ok()?;
        self.open_with_ratchet(cfg, room_id, from, &iv, &frame[13..])
    }

    fn open_direct_with_ratchet(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        iv: &[u8; 12],
        ct: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        let (epoch, counter64) = split_iv(iv);
        if epoch != self.epoch {
            return None;
        }
        let counter = u32::try_from(counter64).ok()?;
        let aad = direct_data_aad(cfg, room_id, from, to);

        if let Some(mk) = self.skipped_mks.get(&counter) {
            let padded = aes256gcm_open(mk, iv, &aad, ct)?;
            let unpadded = Zeroizing::new(unpad(&padded)?);
            if unpadded.len() < ED25519_SIG_LEN {
                return None;
            }
            let sig: [u8; ED25519_SIG_LEN] = unpadded[..ED25519_SIG_LEN].try_into().ok()?;
            let inner = &unpadded[ED25519_SIG_LEN..];
            let digest = direct_data_sig_digest(cfg, room_id, from, to, iv, inner);
            if !ed25519_verify(&self.spk, &digest, &sig) {
                return None;
            }
            let mut removed = self.skipped_mks.remove(&counter);
            if let Some(ref mut k) = removed {
                k.zeroize();
            }
            return Some(Zeroizing::new(inner.to_vec()));
        }

        if counter < self.next_counter {
            return None;
        }
        let gap = counter - self.next_counter;
        if gap > SENDER_KEY_MAX_SKIP {
            return None;
        }
        let mut temp_ck = Zeroizing::new(*self.ck);
        let mut new_skipped: Vec<(u32, Zeroizing<[u8; 32]>)> = Vec::new();
        for idx in self.next_counter..counter {
            let (mk, next_ck) = step_chain(&temp_ck);
            temp_ck.copy_from_slice(&next_ck[..]);
            if counter - idx <= SENDER_KEY_WINDOW as u32 {
                new_skipped.push((idx, mk));
            }
        }
        let (target_mk, after_ck) = step_chain(&temp_ck);
        let padded = aes256gcm_open(&target_mk, iv, &aad, ct)?;
        let unpadded = Zeroizing::new(unpad(&padded)?);
        if unpadded.len() < ED25519_SIG_LEN {
            return None;
        }
        let sig: [u8; ED25519_SIG_LEN] = unpadded[..ED25519_SIG_LEN].try_into().ok()?;
        let inner = &unpadded[ED25519_SIG_LEN..];
        let digest = direct_data_sig_digest(cfg, room_id, from, to, iv, inner);
        if !ed25519_verify(&self.spk, &digest, &sig) {
            return None;
        }
        self.ck.copy_from_slice(&after_ck[..]);
        self.next_counter = counter.checked_add(1)?;
        for (idx, mk) in new_skipped {
            self.skipped_mks.insert(idx, mk);
        }
        while self.skipped_mks.len() > SENDER_KEY_WINDOW {
            if let Some((&oldest, _)) = self.skipped_mks.iter().next() {
                if let Some(mut k) = self.skipped_mks.remove(&oldest) {
                    k.zeroize();
                }
            }
        }
        Some(Zeroizing::new(inner.to_vec()))
    }

    pub fn open_direct_json(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        env: &JsonEnvelope,
    ) -> Option<Zeroizing<Vec<u8>>> {
        if env.v != ENVELOPE_VERSION || !is_valid_peer_id(from) || !is_valid_peer_id(to) {
            return None;
        }
        let iv: [u8; 12] = STANDARD.decode(&env.iv).ok()?.try_into().ok()?;
        let ct = STANDARD.decode(&env.ct).ok()?;
        self.open_direct_with_ratchet(cfg, room_id, from, to, &iv, &ct)
    }

    pub fn open_direct_binary(
        &mut self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        frame: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        if frame.len() < MIN_BINARY_FRAME_LEN
            || frame[0] != PREFIX_BINARY_DIRECT
            || !is_valid_peer_id(from)
            || !is_valid_peer_id(to)
        {
            return None;
        }
        let iv: [u8; 12] = frame[1..13].try_into().ok()?;
        self.open_direct_with_ratchet(cfg, room_id, from, to, &iv, &frame[13..])
    }
}
