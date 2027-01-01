use core::fmt;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::NamespaceConfig;
pub use crate::delegation::{
    delegation_cert_hash, pairing_safety_number, validate_device_label, verify_delegation_cert,
    verify_device_link_request, verify_revocation_tombstone, DelegationCert, DeviceLinkRequest,
    PeerDelegationInfo, RevocationStore, RevocationTombstone, CAP_ALL, CAP_MAILBOX, CAP_ROOM,
    CAP_SESSION,
};
use crate::delegation::{
    delegation_signing_msg, device_pop_msg, is_valid_fingerprint_hex, revocation_signing_msg,
    validate_capabilities, MAX_SAFE_JSON_UINT,
};
use crate::derivations::{hkdf_sha256_32, to_hex, RoomSecret};
use crate::error::CoreError;
use crate::pq::{
    ed25519_public, ed25519_sign, ed25519_verify, mldsa65_public, mldsa65_sign_with_seed,
    mldsa65_verify, EntropySource, ED25519_PUB_LEN, ED25519_SIG_LEN, MLDSA65_PUB_LEN,
    MLDSA65_SIG_LEN, XWING_PUB_LEN,
};
use crate::transcript::transcript_hash;

/// Exact 64-emoji fingerprint table (six entries carry `U+FE0F` and must match byte-for-byte).
pub const EMOJI64: [&str; 64] = [
    "🐢", "🦊", "🐼", "🦁", "🐸", "🐙", "🦉", "🐝", "🐬", "🦄", "🐞", "🦋", "🌵", "🌲", "🍁", "🍄",
    "🌻", "🌙", "⭐", "🔥", "🌈", "⚡", "❄️", "🌊", "🍎", "🍋", "🍇", "🍓", "🥑", "🌽", "🥕", "🍩",
    "🍕", "🥨", "🧀", "🍿", "☕", "🍵", "🧊", "🎈", "🎲", "🎯", "🎸", "🎺", "🥁", "🚀", "🚲", "⛵",
    "🚂", "🗿", "🗝️", "🔔", "🧲", "🧭", "⏳", "📚", "🖍️", "📎", "✂️", "🔍", "💎", "🛡️", "⚙️", "🎁",
];

/// Machine fingerprint (`hex`, 256-bit SHA-256) and short 4-emoji visual badge (`emoji`, 24-bit).
///
/// Always authenticate peers by comparing the full 256-bit `hex` digest or the 60-digit
/// `Session::safety_number()`; the 4-emoji badge is only a human-readable glanceable icon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    pub hex: String,
    pub emoji: String,
}

impl Serialize for Fingerprint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("Fingerprint", 2)?;
        s.serialize_field("hex", &self.hex)?;
        s.serialize_field("emoji", &self.emoji)?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for Fingerprint {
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
        Ok(Self {
            hex: req_str("hex")?,
            emoji: req_str("emoji")?,
        })
    }
}

/// Computes `SHA-256(ed_pub(32) || mldsa_pub(1952))` hex and 4-emoji human fingerprint.
pub fn fingerprint(
    ed_pub: &[u8; ED25519_PUB_LEN],
    mldsa_pub: &[u8; MLDSA65_PUB_LEN],
) -> Fingerprint {
    let mut hasher = Sha256::new();
    hasher.update(ed_pub);
    hasher.update(mldsa_pub);
    let h = hasher.finalize();
    let bits: u32 = ((h[0] as u32) << 16) | ((h[1] as u32) << 8) | (h[2] as u32);
    let mut emoji = String::new();
    emoji.push_str(EMOJI64[((bits >> 18) & 63) as usize]);
    emoji.push_str(EMOJI64[((bits >> 12) & 63) as usize]);
    emoji.push_str(EMOJI64[((bits >> 6) & 63) as usize]);
    emoji.push_str(EMOJI64[(bits & 63) as usize]);
    Fingerprint {
        hex: to_hex(&h),
        emoji,
    }
}

/// Verified peer public keys (`Ed25519 + ML-DSA-65`), including root keys when delegated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerPublicKeys {
    pub ed_pub: String,
    pub mldsa_pub: String,
    pub root_ed_pub: Option<String>,
    pub root_mldsa_pub: Option<String>,
}

impl Serialize for PeerPublicKeys {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = 2
            + usize::from(self.root_ed_pub.is_some())
            + usize::from(self.root_mldsa_pub.is_some());
        let mut s = serializer.serialize_struct("PeerPublicKeys", len)?;
        s.serialize_field("ed_pub", &self.ed_pub)?;
        s.serialize_field("mldsa_pub", &self.mldsa_pub)?;
        if let Some(ref re) = self.root_ed_pub {
            s.serialize_field("root_ed_pub", re)?;
        }
        if let Some(ref rm) = self.root_mldsa_pub {
            s.serialize_field("root_mldsa_pub", rm)?;
        }
        s.end()
    }
}

impl<'de> Deserialize<'de> for PeerPublicKeys {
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
        let opt_str = |k: &str| -> Result<Option<String>, D::Error> {
            match o.get(k) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.clone())),
                _ => Err(serde::de::Error::custom("expected string field")),
            }
        };
        Ok(Self {
            ed_pub: req_str("ed_pub")?,
            mldsa_pub: req_str("mldsa_pub")?,
            root_ed_pub: opt_str("root_ed_pub")?,
            root_mldsa_pub: opt_str("root_mldsa_pub")?,
        })
    }
}

/// Hybrid post-quantum identity (`Ed25519 + ML-DSA-65`, FIPS 204), optionally
/// authorized by a single-hop `DelegationCert` from a root identity.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HybridIdentity {
    ed_seed: [u8; 32],
    mldsa_seed: [u8; 32],
    #[zeroize(skip)]
    ed_pub: [u8; ED25519_PUB_LEN],
    #[zeroize(skip)]
    mldsa_pub: [u8; MLDSA65_PUB_LEN],
    #[zeroize(skip)]
    delegation: Option<DelegationCert>,
    #[zeroize(skip)]
    delegation_namespace: Option<String>,
}

impl fmt::Debug for HybridIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridIdentity")
            .field("fingerprint", &self.fingerprint().hex)
            .field("delegated", &self.delegation.is_some())
            .field("seeds", &"<redacted>")
            .finish()
    }
}

impl HybridIdentity {
    pub fn from_seed(seed: &[u8; 32], cfg: &NamespaceConfig) -> Self {
        let ed_seed = hkdf_sha256_32(seed, cfg.namespace().as_bytes(), b"id/ed25519/v1");
        let mldsa_seed = hkdf_sha256_32(seed, cfg.namespace().as_bytes(), b"id/mldsa65/v1");
        let ed_pub = ed25519_public(&ed_seed);
        let mldsa_pub = mldsa65_public(&mldsa_seed);
        Self {
            ed_seed: *ed_seed,
            mldsa_seed: *mldsa_seed,
            ed_pub,
            mldsa_pub,
            delegation: None,
            delegation_namespace: None,
        }
    }

    pub fn from_seed_b64url(seed_b64url: &str, cfg: &NamespaceConfig) -> Result<Self, CoreError> {
        let bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(seed_b64url)
                .map_err(|_| CoreError::InvalidKeyMaterial)?,
        );
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::InvalidKeyMaterial)?;
        Ok(Self::from_seed(&seed, cfg))
    }

    /// Imports pre-existing raw `Ed25519` and `ML-DSA-65` 32-byte private key seeds directly
    /// without HKDF derivation, preserving legacy public keys and fingerprints byte-for-byte.
    ///
    /// Note: imported keys are identical across namespaces and therefore linkable if reused
    /// across multiple `NamespaceConfig` values. Rejects all-zero seeds.
    pub fn from_key_seeds(
        ed_seed: &[u8; 32],
        mldsa_seed: &[u8; 32],
    ) -> Result<Self, CoreError> {
        if ed_seed.iter().all(|&b| b == 0) || mldsa_seed.iter().all(|&b| b == 0) {
            return Err(CoreError::InvalidKeyMaterial);
        }
        let ed_seed = Zeroizing::new(*ed_seed);
        let mldsa_seed = Zeroizing::new(*mldsa_seed);
        let ed_pub = ed25519_public(&ed_seed);
        let mldsa_pub = mldsa65_public(&mldsa_seed);
        Ok(Self {
            ed_seed: *ed_seed,
            mldsa_seed: *mldsa_seed,
            ed_pub,
            mldsa_pub,
            delegation: None,
            delegation_namespace: None,
        })
    }

    /// Imports pre-existing `Ed25519` and `ML-DSA-65` 32-byte private key seeds from base64url.
    pub fn from_key_seeds_b64url(
        ed_seed_b64url: &str,
        mldsa_seed_b64url: &str,
    ) -> Result<Self, CoreError> {
        let ed_bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(ed_seed_b64url)
                .map_err(|_| CoreError::InvalidKeyMaterial)?,
        );
        let ml_bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(mldsa_seed_b64url)
                .map_err(|_| CoreError::InvalidKeyMaterial)?,
        );
        let ed_seed = Zeroizing::new(
            <[u8; 32]>::try_from(ed_bytes.as_slice())
                .map_err(|_| CoreError::InvalidKeyMaterial)?,
        );
        let mldsa_seed = Zeroizing::new(
            <[u8; 32]>::try_from(ml_bytes.as_slice())
                .map_err(|_| CoreError::InvalidKeyMaterial)?,
        );
        Self::from_key_seeds(&ed_seed, &mldsa_seed)
    }

    pub fn generate(rng: &mut dyn EntropySource, cfg: &NamespaceConfig) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut seed[..]);
        Self::from_seed(&seed, cfg)
    }

    pub fn ed_pub(&self) -> &[u8; ED25519_PUB_LEN] {
        &self.ed_pub
    }

    pub fn mldsa_pub(&self) -> &[u8; MLDSA65_PUB_LEN] {
        &self.mldsa_pub
    }

    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint(&self.ed_pub, &self.mldsa_pub)
    }

    pub fn delegation(&self) -> Option<&DelegationCert> {
        self.delegation.as_ref()
    }

    /// Returns the authorizing root identity's fingerprint when this identity is delegated.
    pub fn root_fingerprint(&self) -> Option<Fingerprint> {
        let cert = self.delegation.as_ref()?;
        let root_ed: [u8; ED25519_PUB_LEN] = URL_SAFE_NO_PAD
            .decode(&cert.root_ed_pub)
            .ok()?
            .try_into()
            .ok()?;
        let root_ml: [u8; MLDSA65_PUB_LEN] = URL_SAFE_NO_PAD
            .decode(&cert.root_mldsa_pub)
            .ok()?
            .try_into()
            .ok()?;
        Some(fingerprint(&root_ed, &root_ml))
    }

    /// Returns the effective user identity fingerprint (root when delegated, device otherwise).
    pub fn effective_fingerprint(&self) -> Fingerprint {
        self.root_fingerprint().unwrap_or_else(|| self.fingerprint())
    }

    /// Attaches a verified single-hop `DelegationCert` authorizing this device identity.
    pub fn with_delegation(
        mut self,
        cfg: &NamespaceConfig,
        cert: DelegationCert,
    ) -> Result<Self, CoreError> {
        let (_, _, _, dev_ed, dev_ml, _) =
            verify_delegation_cert(cfg, &cert, cert.capabilities, None, None)
                .ok_or(CoreError::InvalidInput("invalid delegation certificate"))?;
        if dev_ed != self.ed_pub || dev_ml != self.mldsa_pub {
            return Err(CoreError::InvalidInput(
                "delegation certificate does not match device identity",
            ));
        }
        self.delegation = Some(cert);
        self.delegation_namespace = Some(cfg.namespace().to_string());
        Ok(self)
    }

    /// Creates a deterministic hybrid proof-of-possession `DeviceLinkRequest`.
    pub fn create_device_link_request_deterministic(
        &self,
        cfg: &NamespaceConfig,
        device_label: &str,
        challenge_nonce: &[u8; 16],
        mldsa_sign_seed: &[u8; 32],
    ) -> Result<DeviceLinkRequest, CoreError> {
        if !validate_device_label(device_label) {
            return Err(CoreError::InvalidInput("invalid device label"));
        }
        let msg = device_pop_msg(cfg, &self.ed_pub, &self.mldsa_pub, device_label, challenge_nonce);
        let pop_ed_sig = ed25519_sign(&self.ed_seed, &msg);
        let pop_mldsa_sig = mldsa65_sign_with_seed(&self.mldsa_seed, mldsa_sign_seed, &msg)?;
        Ok(DeviceLinkRequest {
            v: 1,
            device_ed_pub: URL_SAFE_NO_PAD.encode(self.ed_pub),
            device_mldsa_pub: URL_SAFE_NO_PAD.encode(self.mldsa_pub),
            device_label: device_label.to_string(),
            challenge_nonce: URL_SAFE_NO_PAD.encode(challenge_nonce),
            pop_ed_sig: STANDARD.encode(pop_ed_sig),
            pop_mldsa_sig: STANDARD.encode(pop_mldsa_sig),
        })
    }

    /// Creates a hybrid proof-of-possession `DeviceLinkRequest` with fresh randomness.
    pub fn create_device_link_request(
        &self,
        cfg: &NamespaceConfig,
        device_label: &str,
        rng: &mut dyn EntropySource,
    ) -> Result<DeviceLinkRequest, CoreError> {
        let mut nonce = [0u8; 16];
        let mut sign_seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut nonce);
        rng.fill_bytes(&mut sign_seed[..]);
        self.create_device_link_request_deterministic(cfg, device_label, &nonce, &sign_seed)
    }

    /// Issues a deterministic single-hop `DelegationCert` from a root identity.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_delegation_cert_deterministic(
        &self,
        cfg: &NamespaceConfig,
        req: &DeviceLinkRequest,
        serial: u64,
        issued_at: u64,
        expires_at: u64,
        capabilities: u32,
        mldsa_sign_seed: &[u8; 32],
    ) -> Result<DelegationCert, CoreError> {
        if self.delegation.is_some() {
            return Err(CoreError::InvalidInput(
                "delegated identity cannot issue sub-delegations",
            ));
        }
        if serial == 0
            || serial > MAX_SAFE_JSON_UINT
            || issued_at == 0
            || issued_at > MAX_SAFE_JSON_UINT
            || expires_at <= issued_at
            || expires_at > MAX_SAFE_JSON_UINT
        {
            return Err(CoreError::InvalidInput("invalid delegation serial or window"));
        }
        if !validate_capabilities(capabilities) {
            return Err(CoreError::InvalidInput("invalid delegation capabilities"));
        }
        let (dev_ed, dev_ml, _) = verify_device_link_request(cfg, req)
            .ok_or(CoreError::InvalidInput("invalid device link request"))?;
        if dev_ed == self.ed_pub || dev_ml == self.mldsa_pub {
            return Err(CoreError::InvalidInput(
                "root identity cannot delegate to itself or overlapping keys",
            ));
        }
        let msg = delegation_signing_msg(
            cfg,
            &self.ed_pub,
            &self.mldsa_pub,
            &dev_ed,
            &dev_ml,
            &req.device_label,
            serial,
            issued_at,
            expires_at,
            capabilities,
        );
        let root_ed_sig = ed25519_sign(&self.ed_seed, &msg);
        let root_mldsa_sig = mldsa65_sign_with_seed(&self.mldsa_seed, mldsa_sign_seed, &msg)?;
        Ok(DelegationCert {
            v: 1,
            root_ed_pub: URL_SAFE_NO_PAD.encode(self.ed_pub),
            root_mldsa_pub: URL_SAFE_NO_PAD.encode(self.mldsa_pub),
            device_ed_pub: req.device_ed_pub.clone(),
            device_mldsa_pub: req.device_mldsa_pub.clone(),
            device_label: req.device_label.clone(),
            serial,
            issued_at,
            expires_at,
            capabilities,
            root_ed_sig: STANDARD.encode(root_ed_sig),
            root_mldsa_sig: STANDARD.encode(root_mldsa_sig),
        })
    }

    /// Issues a single-hop `DelegationCert` from a root identity using caller entropy.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_delegation_cert(
        &self,
        cfg: &NamespaceConfig,
        req: &DeviceLinkRequest,
        serial: u64,
        issued_at: u64,
        expires_at: u64,
        capabilities: u32,
        rng: &mut dyn EntropySource,
    ) -> Result<DelegationCert, CoreError> {
        let mut sign_seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut sign_seed[..]);
        self.issue_delegation_cert_deterministic(
            cfg,
            req,
            serial,
            issued_at,
            expires_at,
            capabilities,
            &sign_seed,
        )
    }

    /// Issues a deterministic monotonic hybrid-signed `RevocationTombstone` from a root identity.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_revocation_tombstone_deterministic(
        &self,
        cfg: &NamespaceConfig,
        rev_seq: u64,
        issued_at: u64,
        revoked_device_hex: Option<String>,
        revoked_serial: Option<u64>,
        min_valid_serial: u64,
        mldsa_sign_seed: &[u8; 32],
    ) -> Result<RevocationTombstone, CoreError> {
        if self.delegation.is_some() {
            return Err(CoreError::InvalidInput(
                "delegated identity cannot issue revocation tombstones",
            ));
        }
        if rev_seq == 0
            || rev_seq > MAX_SAFE_JSON_UINT
            || issued_at == 0
            || issued_at > MAX_SAFE_JSON_UINT
            || min_valid_serial == 0
            || min_valid_serial > MAX_SAFE_JSON_UINT
            || revoked_serial.is_some_and(|s| s == 0 || s > MAX_SAFE_JSON_UINT)
        {
            return Err(CoreError::InvalidInput("invalid revocation parameters"));
        }
        if revoked_device_hex.is_none() && revoked_serial.is_none() && min_valid_serial == 1 {
            return Err(CoreError::InvalidInput("no-op revocation tombstone"));
        }
        let self_hex = self.fingerprint().hex;
        let dev_bytes_storage: [u8; 32];
        let dev_bytes: &[u8] = match revoked_device_hex.as_deref() {
            Some(hex) => {
                if !is_valid_fingerprint_hex(hex) || hex == self_hex {
                    return Err(CoreError::InvalidInput("invalid revoked device fingerprint"));
                }
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                        .map_err(|_| CoreError::InvalidInput("invalid revoked device hex"))?;
                }
                dev_bytes_storage = out;
                &dev_bytes_storage
            }
            None => &[],
        };
        let msg = revocation_signing_msg(
            cfg,
            &self.ed_pub,
            &self.mldsa_pub,
            rev_seq,
            issued_at,
            dev_bytes,
            revoked_serial.unwrap_or(0),
            min_valid_serial,
        );
        let root_ed_sig = ed25519_sign(&self.ed_seed, &msg);
        let root_mldsa_sig = mldsa65_sign_with_seed(&self.mldsa_seed, mldsa_sign_seed, &msg)?;
        Ok(RevocationTombstone {
            v: 1,
            root_ed_pub: URL_SAFE_NO_PAD.encode(self.ed_pub),
            root_mldsa_pub: URL_SAFE_NO_PAD.encode(self.mldsa_pub),
            rev_seq,
            issued_at,
            revoked_device_hex,
            revoked_serial,
            min_valid_serial,
            root_ed_sig: STANDARD.encode(root_ed_sig),
            root_mldsa_sig: STANDARD.encode(root_mldsa_sig),
        })
    }

    /// Issues a monotonic hybrid-signed `RevocationTombstone` using caller entropy.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_revocation_tombstone(
        &self,
        cfg: &NamespaceConfig,
        rev_seq: u64,
        issued_at: u64,
        revoked_device_hex: Option<String>,
        revoked_serial: Option<u64>,
        min_valid_serial: u64,
        rng: &mut dyn EntropySource,
    ) -> Result<RevocationTombstone, CoreError> {
        let mut sign_seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut sign_seed[..]);
        self.issue_revocation_tombstone_deterministic(
            cfg,
            rev_seq,
            issued_at,
            revoked_device_hex,
            revoked_serial,
            min_valid_serial,
            &sign_seed,
        )
    }

    fn checked_delegation_for(
        &self,
        cfg: &NamespaceConfig,
        required_cap: u32,
    ) -> Result<Option<(DelegationCert, [u8; 32])>, CoreError> {
        let Some(ref cert) = self.delegation else {
            return Ok(None);
        };
        if self.delegation_namespace.as_deref() != Some(cfg.namespace()) {
            return Err(CoreError::InvalidInput(
                "delegation namespace does not match config",
            ));
        }
        let (_, _, _, dev_ed, dev_ml, cert_hash) =
            verify_delegation_cert(cfg, cert, required_cap, None, None)
                .ok_or(CoreError::InvalidInput("delegation lacks required capability"))?;
        if dev_ed != self.ed_pub || dev_ml != self.mldsa_pub {
            return Err(CoreError::InvalidInput(
                "delegation certificate does not match device identity",
            ));
        }
        Ok(Some((cert.clone(), cert_hash)))
    }

    /// Produces a deterministic hybrid signature assertion bound to `rk` for golden vectors.
    pub fn assert_for_room_deterministic(
        &self,
        cfg: &NamespaceConfig,
        room_id: &str,
        peer_id: &str,
        rk: &[u8; XWING_PUB_LEN],
        mldsa_sign_seed: &[u8; 32],
    ) -> Result<IdentityAssertion, CoreError> {
        let (delegation, msg) = match self.checked_delegation_for(cfg, CAP_ROOM)? {
            Some((cert, cert_hash)) => (
                Some(cert),
                identity_delegated_binding_msg(cfg, room_id, peer_id, rk, &cert_hash),
            ),
            None => (None, identity_binding_msg(cfg, room_id, peer_id, rk)),
        };
        let ed_sig = ed25519_sign(&self.ed_seed, &msg);
        let mldsa_sig = mldsa65_sign_with_seed(&self.mldsa_seed, mldsa_sign_seed, &msg)?;
        Ok(IdentityAssertion {
            ed_pub: URL_SAFE_NO_PAD.encode(self.ed_pub),
            mldsa_pub: URL_SAFE_NO_PAD.encode(self.mldsa_pub),
            ed_sig: STANDARD.encode(ed_sig),
            mldsa_sig: STANDARD.encode(mldsa_sig),
            name: None,
            hue: None,
            glyph: None,
            delegation,
        })
    }

    pub fn assert_for_room(
        &self,
        cfg: &NamespaceConfig,
        room_id: &str,
        peer_id: &str,
        rk: &[u8; XWING_PUB_LEN],
        rng: &mut dyn EntropySource,
    ) -> Result<IdentityAssertion, CoreError> {
        let mut sign_seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut sign_seed[..]);
        self.assert_for_room_deterministic(cfg, room_id, peer_id, rk, &sign_seed)
    }

    /// Dual-signs a Sender Key epoch `(epoch, gen, counter, spk)` to bind it to this identity.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_skey_deterministic(
        &self,
        cfg: &NamespaceConfig,
        room_id: &str,
        peer_id: &str,
        epoch: &[u8; 4],
        gen: u64,
        counter: u32,
        spk: &[u8; ED25519_PUB_LEN],
        mldsa_sign_seed: &[u8; 32],
    ) -> Result<SkeyIdentitySig, CoreError> {
        let msg = skey_identity_binding_msg(cfg, room_id, peer_id, epoch, gen, counter, spk);
        let ed_sig = ed25519_sign(&self.ed_seed, &msg);
        let mldsa_sig = mldsa65_sign_with_seed(&self.mldsa_seed, mldsa_sign_seed, &msg)?;
        Ok(SkeyIdentitySig {
            ed_sig: STANDARD.encode(ed_sig),
            mldsa_sig: STANDARD.encode(mldsa_sig),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_skey(
        &self,
        cfg: &NamespaceConfig,
        room_id: &str,
        peer_id: &str,
        epoch: &[u8; 4],
        gen: u64,
        counter: u32,
        spk: &[u8; ED25519_PUB_LEN],
        rng: &mut dyn EntropySource,
    ) -> Result<SkeyIdentitySig, CoreError> {
        let mut sign_seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut sign_seed[..]);
        self.sign_skey_deterministic(cfg, room_id, peer_id, epoch, gen, counter, spk, &sign_seed)
    }

    /// Dual-signs a pairwise direct Sender Key epoch `(epoch, gen, counter, spk)` bound to `to`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_dskey_deterministic(
        &self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        epoch: &[u8; 4],
        gen: u64,
        counter: u32,
        spk: &[u8; ED25519_PUB_LEN],
        mldsa_sign_seed: &[u8; 32],
    ) -> Result<SkeyIdentitySig, CoreError> {
        let msg = dskey_identity_binding_msg(cfg, room_id, from, to, epoch, gen, counter, spk);
        let ed_sig = ed25519_sign(&self.ed_seed, &msg);
        let mldsa_sig = mldsa65_sign_with_seed(&self.mldsa_seed, mldsa_sign_seed, &msg)?;
        Ok(SkeyIdentitySig {
            ed_sig: STANDARD.encode(ed_sig),
            mldsa_sig: STANDARD.encode(mldsa_sig),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_dskey(
        &self,
        cfg: &NamespaceConfig,
        room_id: &str,
        from: &str,
        to: &str,
        epoch: &[u8; 4],
        gen: u64,
        counter: u32,
        spk: &[u8; ED25519_PUB_LEN],
        rng: &mut dyn EntropySource,
    ) -> Result<SkeyIdentitySig, CoreError> {
        let mut sign_seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut sign_seed[..]);
        self.sign_dskey_deterministic(
            cfg, room_id, from, to, epoch, gen, counter, spk, &sign_seed,
        )
    }

    /// Dual-signs a `Sessions` public bundle (`kx || xw || mk`).
    pub fn sign_bundle_deterministic(
        &self,
        cfg: &NamespaceConfig,
        kx: &[u8; 32],
        xw: &[u8; 1216],
        mk: &[u8; 1568],
        mldsa_sign_seed: &[u8; 32],
    ) -> Result<BundleIdentity, CoreError> {
        let (delegation, msg) = match self.checked_delegation_for(cfg, CAP_SESSION)? {
            Some((cert, cert_hash)) => (
                Some(cert),
                bundle_delegated_binding_msg(cfg, kx, xw, mk, &cert_hash),
            ),
            None => (None, bundle_binding_msg(cfg, kx, xw, mk)),
        };
        let ed_sig = ed25519_sign(&self.ed_seed, &msg);
        let mldsa_sig = mldsa65_sign_with_seed(&self.mldsa_seed, mldsa_sign_seed, &msg)?;
        Ok(BundleIdentity {
            ed_pub: URL_SAFE_NO_PAD.encode(self.ed_pub),
            mldsa_pub: URL_SAFE_NO_PAD.encode(self.mldsa_pub),
            ed_sig: STANDARD.encode(ed_sig),
            mldsa_sig: STANDARD.encode(mldsa_sig),
            delegation,
        })
    }

    pub fn sign_bundle(
        &self,
        cfg: &NamespaceConfig,
        kx: &[u8; 32],
        xw: &[u8; 1216],
        mk: &[u8; 1568],
        rng: &mut dyn EntropySource,
    ) -> Result<BundleIdentity, CoreError> {
        let mut sign_seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut sign_seed[..]);
        self.sign_bundle_deterministic(cfg, kx, xw, mk, &sign_seed)
    }
}

pub fn identity_binding_msg(
    cfg: &NamespaceConfig,
    room_id: &str,
    peer_id: &str,
    rk: &[u8; XWING_PUB_LEN],
) -> [u8; 32] {
    transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"id/v1",
        room_id.as_bytes(),
        peer_id.as_bytes(),
        rk,
    ])
}

pub fn identity_delegated_binding_msg(
    cfg: &NamespaceConfig,
    room_id: &str,
    peer_id: &str,
    rk: &[u8; XWING_PUB_LEN],
    cert_hash: &[u8; 32],
) -> [u8; 32] {
    transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"id-del/v1",
        room_id.as_bytes(),
        peer_id.as_bytes(),
        rk,
        cert_hash,
    ])
}

pub fn skey_identity_binding_msg(
    cfg: &NamespaceConfig,
    room_id: &str,
    peer_id: &str,
    epoch: &[u8; 4],
    gen: u64,
    counter: u32,
    spk: &[u8; ED25519_PUB_LEN],
) -> [u8; 32] {
    transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"skey-id/v1",
        room_id.as_bytes(),
        peer_id.as_bytes(),
        epoch,
        &gen.to_be_bytes(),
        &counter.to_be_bytes(),
        spk,
    ])
}

#[allow(clippy::too_many_arguments)]
pub fn dskey_identity_binding_msg(
    cfg: &NamespaceConfig,
    room_id: &str,
    from: &str,
    to: &str,
    epoch: &[u8; 4],
    gen: u64,
    counter: u32,
    spk: &[u8; ED25519_PUB_LEN],
) -> [u8; 32] {
    transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"dskey-id/v1",
        room_id.as_bytes(),
        from.as_bytes(),
        to.as_bytes(),
        epoch,
        &gen.to_be_bytes(),
        &counter.to_be_bytes(),
        spk,
    ])
}

/// Hybrid identity signature binding a Sender Key epoch `(epoch, gen, counter, spk)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkeyIdentitySig {
    pub ed_sig: String,
    pub mldsa_sig: String,
}

impl Serialize for SkeyIdentitySig {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("SkeyIdentitySig", 2)?;
        s.serialize_field("ed_sig", &self.ed_sig)?;
        s.serialize_field("mldsa_sig", &self.mldsa_sig)?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for SkeyIdentitySig {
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
        Ok(Self {
            ed_sig: req_str("ed_sig")?,
            mldsa_sig: req_str("mldsa_sig")?,
        })
    }
}

pub fn bundle_binding_msg(
    cfg: &NamespaceConfig,
    kx: &[u8; 32],
    xw: &[u8; 1216],
    mk: &[u8; 1568],
) -> [u8; 32] {
    transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"session/bundle-id/v1",
        kx,
        xw,
        mk,
    ])
}

pub fn bundle_delegated_binding_msg(
    cfg: &NamespaceConfig,
    kx: &[u8; 32],
    xw: &[u8; 1216],
    mk: &[u8; 1568],
    cert_hash: &[u8; 32],
) -> [u8; 32] {
    transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"session/bundle-id-del/v1",
        kx,
        xw,
        mk,
        cert_hash,
    ])
}

/// Wire format for `hello.id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityAssertion {
    pub ed_pub: String,
    pub mldsa_pub: String,
    pub ed_sig: String,
    pub mldsa_sig: String,
    pub name: Option<String>,
    pub hue: Option<u16>,
    pub glyph: Option<String>,
    pub delegation: Option<DelegationCert>,
}

impl Serialize for IdentityAssertion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = 4
            + usize::from(self.name.is_some())
            + usize::from(self.hue.is_some())
            + usize::from(self.glyph.is_some())
            + usize::from(self.delegation.is_some());
        let mut s = serializer.serialize_struct("IdentityAssertion", len)?;
        s.serialize_field("ed_pub", &self.ed_pub)?;
        s.serialize_field("mldsa_pub", &self.mldsa_pub)?;
        s.serialize_field("ed_sig", &self.ed_sig)?;
        s.serialize_field("mldsa_sig", &self.mldsa_sig)?;
        if let Some(ref v) = self.name {
            s.serialize_field("name", v)?;
        }
        if let Some(v) = self.hue {
            s.serialize_field("hue", &v)?;
        }
        if let Some(ref v) = self.glyph {
            s.serialize_field("glyph", v)?;
        }
        if let Some(ref d) = self.delegation {
            s.serialize_field("delegation", &d.to_value())?;
        }
        s.end()
    }
}

impl<'de> Deserialize<'de> for IdentityAssertion {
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
        let opt_str = |k: &str| -> Result<Option<String>, D::Error> {
            match o.get(k) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.clone())),
                Some(_) => Err(serde::de::Error::custom("expected string field")),
            }
        };
        let hue = match o.get("hue") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) => {
                let raw = n
                    .as_u64()
                    .ok_or_else(|| serde::de::Error::custom("invalid hue"))?;
                Some(u16::try_from(raw).map_err(|_| serde::de::Error::custom("invalid hue"))?)
            }
            Some(_) => return Err(serde::de::Error::custom("invalid hue")),
        };
        let delegation = match o.get("delegation") {
            None | Some(Value::Null) => None,
            Some(dv) => Some(
                DelegationCert::from_value(dv)
                    .ok_or_else(|| serde::de::Error::custom("invalid delegation"))?,
            ),
        };
        Ok(Self {
            ed_pub: req_str("ed_pub")?,
            mldsa_pub: req_str("mldsa_pub")?,
            ed_sig: req_str("ed_sig")?,
            mldsa_sig: req_str("mldsa_sig")?,
            name: opt_str("name")?,
            hue,
            glyph: opt_str("glyph")?,
            delegation,
        })
    }
}

/// Wire format for a hybrid identity attached to a `Sessions` public bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleIdentity {
    pub ed_pub: String,
    pub mldsa_pub: String,
    pub ed_sig: String,
    pub mldsa_sig: String,
    pub delegation: Option<DelegationCert>,
}

impl Serialize for BundleIdentity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = 4 + usize::from(self.delegation.is_some());
        let mut s = serializer.serialize_struct("BundleIdentity", len)?;
        s.serialize_field("ed_pub", &self.ed_pub)?;
        s.serialize_field("mldsa_pub", &self.mldsa_pub)?;
        s.serialize_field("ed_sig", &self.ed_sig)?;
        s.serialize_field("mldsa_sig", &self.mldsa_sig)?;
        if let Some(ref d) = self.delegation {
            s.serialize_field("delegation", &d.to_value())?;
        }
        s.end()
    }
}

impl<'de> Deserialize<'de> for BundleIdentity {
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
        let delegation = match o.get("delegation") {
            None | Some(Value::Null) => None,
            Some(dv) => Some(
                DelegationCert::from_value(dv)
                    .ok_or_else(|| serde::de::Error::custom("invalid delegation"))?,
            ),
        };
        Ok(Self {
            ed_pub: req_str("ed_pub")?,
            mldsa_pub: req_str("mldsa_pub")?,
            ed_sig: req_str("ed_sig")?,
            mldsa_sig: req_str("mldsa_sig")?,
            delegation,
        })
    }
}

fn decode_sig_flexible<const N: usize>(s: &str) -> Option<[u8; N]> {
    STANDARD
        .decode(s)
        .or_else(|_| URL_SAFE_NO_PAD.decode(s))
        .ok()
        .and_then(|v| v.try_into().ok())
}

/// Verifies both `Ed25519` and `ML-DSA-65` signatures in `hello.id` bound to `rk`,
/// enforcing optional delegation certificate validation, time window, and revocation state.
///
/// Returns `(device_ed_pub, device_mldsa_pub, effective_fingerprint, optional_delegation_info)`.
#[allow(clippy::type_complexity)]
pub fn verify_identity_assertion_at(
    cfg: &NamespaceConfig,
    room_id: &str,
    peer_id: &str,
    rk: &[u8; XWING_PUB_LEN],
    assertion: &IdentityAssertion,
    now_unix_s: Option<u64>,
    revocations: Option<&RevocationStore>,
) -> Option<(
    [u8; ED25519_PUB_LEN],
    [u8; MLDSA65_PUB_LEN],
    Fingerprint,
    Option<PeerDelegationInfo>,
)> {
    let ed_pub: [u8; ED25519_PUB_LEN] = URL_SAFE_NO_PAD
        .decode(&assertion.ed_pub)
        .ok()?
        .try_into()
        .ok()?;
    let mldsa_pub: [u8; MLDSA65_PUB_LEN] = URL_SAFE_NO_PAD
        .decode(&assertion.mldsa_pub)
        .ok()?
        .try_into()
        .ok()?;
    let ed_sig: [u8; ED25519_SIG_LEN] = decode_sig_flexible(&assertion.ed_sig)?;
    let mldsa_sig: [u8; MLDSA65_SIG_LEN] = decode_sig_flexible(&assertion.mldsa_sig)?;
    let (msg, effective_fp, del_info) = match &assertion.delegation {
        Some(cert) => {
            let (info, _, _, dev_ed, dev_ml, cert_hash) =
                verify_delegation_cert(cfg, cert, CAP_ROOM, now_unix_s, revocations)?;
            if dev_ed != ed_pub || dev_ml != mldsa_pub {
                return None;
            }
            let m = identity_delegated_binding_msg(cfg, room_id, peer_id, rk, &cert_hash);
            let root_fp = info.root.clone();
            (m, root_fp, Some(info))
        }
        None => (
            identity_binding_msg(cfg, room_id, peer_id, rk),
            fingerprint(&ed_pub, &mldsa_pub),
            None,
        ),
    };
    if !ed25519_verify(&ed_pub, &msg, &ed_sig) {
        return None;
    }
    if !mldsa65_verify(&mldsa_pub, &msg, &mldsa_sig) {
        return None;
    }
    Some((ed_pub, mldsa_pub, effective_fp, del_info))
}

/// Verifies both `Ed25519` and `ML-DSA-65` signatures in `hello.id` bound to `rk`.
/// Returns `Some((device_ed_pub, device_mldsa_pub, effective_fingerprint))` iff valid.
pub fn verify_identity_assertion_keys(
    cfg: &NamespaceConfig,
    room_id: &str,
    peer_id: &str,
    rk: &[u8; XWING_PUB_LEN],
    assertion: &IdentityAssertion,
) -> Option<([u8; ED25519_PUB_LEN], [u8; MLDSA65_PUB_LEN], Fingerprint)> {
    verify_identity_assertion_at(cfg, room_id, peer_id, rk, assertion, None, None)
        .map(|(ed, ml, fp, _)| (ed, ml, fp))
}

/// Verifies both `Ed25519` and `ML-DSA-65` signatures in `hello.id` bound to `rk`.
/// Returns `Some(effective_fingerprint)` iff valid.
pub fn verify_identity_assertion(
    cfg: &NamespaceConfig,
    room_id: &str,
    peer_id: &str,
    rk: &[u8; XWING_PUB_LEN],
    assertion: &IdentityAssertion,
) -> Option<Fingerprint> {
    verify_identity_assertion_keys(cfg, room_id, peer_id, rk, assertion).map(|(_, _, fp)| fp)
}

/// Verifies both `Ed25519` and `ML-DSA-65` signatures binding a Sender Key epoch to a peer identity.
#[allow(clippy::too_many_arguments)]
pub fn verify_skey_identity_sig(
    cfg: &NamespaceConfig,
    room_id: &str,
    peer_id: &str,
    epoch: &[u8; 4],
    gen: u64,
    counter: u32,
    spk: &[u8; ED25519_PUB_LEN],
    ed_pub: &[u8; ED25519_PUB_LEN],
    mldsa_pub: &[u8; MLDSA65_PUB_LEN],
    sig: &SkeyIdentitySig,
) -> bool {
    let Some(ed_sig): Option<[u8; ED25519_SIG_LEN]> = decode_sig_flexible(&sig.ed_sig) else {
        return false;
    };
    let Some(mldsa_sig): Option<[u8; MLDSA65_SIG_LEN]> = decode_sig_flexible(&sig.mldsa_sig) else {
        return false;
    };
    let msg = skey_identity_binding_msg(cfg, room_id, peer_id, epoch, gen, counter, spk);
    ed25519_verify(ed_pub, &msg, &ed_sig) && mldsa65_verify(mldsa_pub, &msg, &mldsa_sig)
}

/// Verifies both `Ed25519` and `ML-DSA-65` signatures binding a pairwise direct Sender Key epoch.
#[allow(clippy::too_many_arguments)]
pub fn verify_dskey_identity_sig(
    cfg: &NamespaceConfig,
    room_id: &str,
    from: &str,
    to: &str,
    epoch: &[u8; 4],
    gen: u64,
    counter: u32,
    spk: &[u8; ED25519_PUB_LEN],
    ed_pub: &[u8; ED25519_PUB_LEN],
    mldsa_pub: &[u8; MLDSA65_PUB_LEN],
    sig: &SkeyIdentitySig,
) -> bool {
    let Some(ed_sig): Option<[u8; ED25519_SIG_LEN]> = decode_sig_flexible(&sig.ed_sig) else {
        return false;
    };
    let Some(mldsa_sig): Option<[u8; MLDSA65_SIG_LEN]> = decode_sig_flexible(&sig.mldsa_sig) else {
        return false;
    };
    let msg = dskey_identity_binding_msg(cfg, room_id, from, to, epoch, gen, counter, spk);
    ed25519_verify(ed_pub, &msg, &ed_sig) && mldsa65_verify(mldsa_pub, &msg, &mldsa_sig)
}

/// Verifies a session bundle identity (standalone or delegated), enforcing `CAP_SESSION`,
/// optional time window, and optional revocation store.
#[allow(clippy::type_complexity)]
pub fn verify_bundle_identity_at(
    cfg: &NamespaceConfig,
    kx: &[u8; 32],
    xw: &[u8; 1216],
    mk: &[u8; 1568],
    id: &BundleIdentity,
    now_unix_s: Option<u64>,
    revocations: Option<&RevocationStore>,
) -> Option<(
    [u8; ED25519_PUB_LEN],
    [u8; MLDSA65_PUB_LEN],
    Option<([u8; ED25519_PUB_LEN], [u8; MLDSA65_PUB_LEN], [u8; 32], PeerDelegationInfo)>,
)> {
    let ed_pub: [u8; ED25519_PUB_LEN] = URL_SAFE_NO_PAD.decode(&id.ed_pub).ok()?.try_into().ok()?;
    let mldsa_pub: [u8; MLDSA65_PUB_LEN] = URL_SAFE_NO_PAD
        .decode(&id.mldsa_pub)
        .ok()?
        .try_into()
        .ok()?;
    let ed_sig: [u8; ED25519_SIG_LEN] = decode_sig_flexible(&id.ed_sig)?;
    let mldsa_sig: [u8; MLDSA65_SIG_LEN] = decode_sig_flexible(&id.mldsa_sig)?;
    let (msg, del_meta) = match &id.delegation {
        Some(cert) => {
            let (info, root_ed, root_ml, dev_ed, dev_ml, cert_hash) =
                verify_delegation_cert(cfg, cert, CAP_SESSION, now_unix_s, revocations)?;
            if dev_ed != ed_pub || dev_ml != mldsa_pub {
                return None;
            }
            let m = bundle_delegated_binding_msg(cfg, kx, xw, mk, &cert_hash);
            (m, Some((root_ed, root_ml, cert_hash, info)))
        }
        None => (bundle_binding_msg(cfg, kx, xw, mk), None),
    };
    if !ed25519_verify(&ed_pub, &msg, &ed_sig) {
        return None;
    }
    if !mldsa65_verify(&mldsa_pub, &msg, &mldsa_sig) {
        return None;
    }
    Some((ed_pub, mldsa_pub, del_meta))
}

/// Verifies both `Ed25519` and `ML-DSA-65` signatures binding a hybrid identity to a session bundle.
pub fn verify_bundle_identity(
    cfg: &NamespaceConfig,
    kx: &[u8; 32],
    xw: &[u8; 1216],
    mk: &[u8; 1568],
    id: &BundleIdentity,
) -> Option<([u8; ED25519_PUB_LEN], [u8; MLDSA65_PUB_LEN])> {
    verify_bundle_identity_at(cfg, kx, xw, mk, id, None, None).map(|(ed, ml, _)| (ed, ml))
}

/// Maximum number of endpoints carried in a multi-endpoint invite `#fragment`.
pub const MAX_INVITE_ENDPOINTS: usize = 16;

/// Maximum UTF-8 byte length of a single invite endpoint URL.
pub const MAX_INVITE_ENDPOINT_LEN: usize = 512;

/// Parsed room invite fragment containing the room secret and zero or more operator endpoints.
#[derive(Clone, Debug)]
pub struct InviteData {
    pub secret: RoomSecret,
    pub endpoints: Vec<String>,
}

fn validate_invite_param(param: &str) -> Result<(), CoreError> {
    if param.is_empty() || param.len() > 64 {
        return Err(CoreError::InvalidInput("invalid invite parameter name"));
    }
    if param == "e" {
        return Err(CoreError::InvalidInput(
            "invite parameter name 'e' is reserved",
        ));
    }
    if !param
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(CoreError::InvalidInput(
            "invite parameter name contains invalid characters",
        ));
    }
    Ok(())
}

fn is_valid_ipv4(host: &str) -> bool {
    let mut parts = host.split('.');
    let mut count = 0usize;
    for part in parts.by_ref() {
        count += 1;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if part.parse::<u8>().is_err() {
            return false;
        }
    }
    count == 4
}

fn is_valid_ipv6_bracketed(host: &str) -> bool {
    let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return false;
    };
    !inner.is_empty()
        && inner.len() <= 45
        && inner.contains(':')
        && inner
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn is_loopback_or_onion_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "localhost"
        || lower == "127.0.0.1"
        || lower == "[::1]"
        || lower.ends_with(".onion")
}

fn validate_invite_endpoint(endpoint: &str) -> Result<(), CoreError> {
    if endpoint.is_empty() || endpoint.len() > MAX_INVITE_ENDPOINT_LEN {
        return Err(CoreError::InvalidInput("invalid invite endpoint length"));
    }
    // Reject all whitespace, ASCII control chars, and non-ASCII bytes (prevents bidi/C1 spoofing).
    if !endpoint.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(CoreError::InvalidInput(
            "invite endpoint must contain only printable ASCII without spaces",
        ));
    }
    // Reject backslashes (parser differentials), queries, and fragments (SSRF injection on append).
    if endpoint.contains('\\') || endpoint.contains('?') || endpoint.contains('#') {
        return Err(CoreError::InvalidInput(
            "invite endpoint must not contain backslash, query, or fragment",
        ));
    }
    let lower = endpoint.to_ascii_lowercase();
    let (is_tls, rest) = if lower.starts_with("wss://") {
        (true, &endpoint[6..])
    } else if lower.starts_with("https://") {
        (true, &endpoint[8..])
    } else if lower.starts_with("ws://") {
        (false, &endpoint[5..])
    } else if lower.starts_with("http://") {
        (false, &endpoint[7..])
    } else {
        return Err(CoreError::InvalidInput(
            "invite endpoint must use ws://, wss://, http://, or https://",
        ));
    };
    let (authority, _path) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(CoreError::InvalidInput(
            "invite endpoint missing host or contains userinfo",
        ));
    }
    let (host, port_opt) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(CoreError::InvalidInput("unclosed IPv6 literal"));
        };
        let h = &authority[..=end];
        let rem = &authority[end + 1..];
        if rem.is_empty() {
            (h, None)
        } else if let Some(p) = rem.strip_prefix(':') {
            (h, Some(p))
        } else {
            return Err(CoreError::InvalidInput("invalid IPv6 authority suffix"));
        }
    } else if let Some((h, p)) = authority.split_once(':') {
        if p.contains(':') {
            return Err(CoreError::InvalidInput("invalid port separator"));
        }
        (h, Some(p))
    } else {
        (authority, None)
    };
    if let Some(p) = port_opt {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CoreError::InvalidInput("invalid invite endpoint port"));
        }
        if p.parse::<u16>().ok().filter(|&n| n >= 1).is_none() {
            return Err(CoreError::InvalidInput("invite endpoint port out of range"));
        }
    }
    let host_ok = if host.starts_with('[') {
        is_valid_ipv6_bracketed(host)
    } else {
        is_valid_ipv4(host) || is_valid_hostname(host)
    };
    if !host_ok {
        return Err(CoreError::InvalidInput("invalid invite endpoint host"));
    }
    if !is_tls && !is_loopback_or_onion_host(host) {
        return Err(CoreError::InvalidInput(
            "cleartext ws:// or http:// invite endpoint is only allowed for .onion or loopback hosts",
        ));
    }
    Ok(())
}

/// Encodes a room secret into a URL `#` fragment (bare or named parameter).
///
/// Rejects invalid parameter names (anything outside `^[A-Za-z0-9_-]{1,64}$` or `"e"`)
/// by falling back to the bare `#<b64url(secret)>` form so `#fragment` injection cannot occur.
pub fn encode_invite_fragment(secret: &RoomSecret, param: Option<&str>) -> Zeroizing<String> {
    let b64 = secret.to_b64url();
    match param {
        Some(name) if validate_invite_param(name).is_ok() => {
            Zeroizing::new(format!("#{name}={}", &*b64))
        }
        _ => Zeroizing::new(format!("#{}", &*b64)),
    }
}

/// Encodes a room secret and optional operator endpoint list into a URL `#` fragment.
///
/// Deduplicates identical endpoints while preserving first-seen order.
/// When `endpoints` is empty, returns the exact single-secret fragment form
/// (`#<b64url(secret)>` or `#<param>=<b64url(secret)>`).
/// When `endpoints` is non-empty, returns
/// `#<param_or_s>=<b64url(secret)>&e=<b64url(ep_0)>&e=<b64url(ep_1)>...`.
pub fn encode_multi_invite_fragment(
    secret: &RoomSecret,
    endpoints: &[String],
    param: Option<&str>,
) -> Result<Zeroizing<String>, CoreError> {
    if let Some(p) = param {
        validate_invite_param(p)?;
    }
    if endpoints.len() > MAX_INVITE_ENDPOINTS {
        return Err(CoreError::InvalidInput("too many invite endpoints"));
    }
    let mut dedup: Vec<&str> = Vec::with_capacity(endpoints.len());
    for ep in endpoints {
        validate_invite_endpoint(ep)?;
        if !dedup.contains(&ep.as_str()) {
            dedup.push(ep.as_str());
        }
    }
    if dedup.is_empty() {
        return Ok(encode_invite_fragment(secret, param));
    }
    let key = param.unwrap_or("s");
    let b64 = secret.to_b64url();
    let mut out = Zeroizing::new(format!("#{key}={}", &*b64));
    for ep in dedup {
        out.push_str("&e=");
        out.push_str(&URL_SAFE_NO_PAD.encode(ep.as_bytes()));
    }
    Ok(out)
}

/// Parses a room secret and optional endpoint list from a URL `#` fragment
/// (with or without leading `#`).
pub fn parse_multi_invite_fragment(fragment: &str, param: Option<&str>) -> Option<InviteData> {
    let raw = fragment.strip_prefix('#').unwrap_or(fragment);
    if raw.is_empty() || raw.len() > 16_384 {
        return None;
    }
    if let Some(p) = param {
        if validate_invite_param(p).is_err() {
            return None;
        }
    }
    if !raw.contains('=') && !raw.contains('&') {
        if param.is_some() {
            return None;
        }
        let secret = RoomSecret::from_b64url(raw).ok()?;
        return Some(InviteData {
            secret,
            endpoints: Vec::new(),
        });
    }
    let expected_key = param.unwrap_or("s");
    let parts: Vec<&str> = raw.split('&').collect();
    if parts.is_empty() || parts.len() > MAX_INVITE_ENDPOINTS + 1 {
        return None;
    }
    let mut secret: Option<RoomSecret> = None;
    let mut endpoints: Vec<String> = Vec::new();
    for part in parts {
        if part.is_empty() {
            return None;
        }
        let (k, v) = part.split_once('=')?;
        if v.is_empty() {
            return None;
        }
        if k == expected_key {
            if secret.is_some() {
                return None;
            }
            secret = Some(RoomSecret::from_b64url(v).ok()?);
        } else if k == "e" {
            if endpoints.len() >= MAX_INVITE_ENDPOINTS {
                return None;
            }
            let bytes = URL_SAFE_NO_PAD.decode(v).ok()?;
            let ep = String::from_utf8(bytes).ok()?;
            validate_invite_endpoint(&ep).ok()?;
            if !endpoints.contains(&ep) {
                endpoints.push(ep);
            }
        } else {
            return None;
        }
    }
    // Reject bare `#s=<secret>` without `&e=` when caller did not request param `"s"`.
    if param.is_none() && endpoints.is_empty() {
        return None;
    }
    Some(InviteData {
        secret: secret?,
        endpoints,
    })
}

/// Parses a room secret from a URL `#` fragment (with or without leading `#`).
///
/// Accepts bare `#<secret>`, named `#<param>=<secret>`, and multi-endpoint
/// `#<param_or_s>=<secret>&e=<ep>...` fragments.
pub fn parse_invite_fragment(fragment: &str, param: Option<&str>) -> Option<RoomSecret> {
    parse_multi_invite_fragment(fragment, param).map(|d| d.secret)
}

/// Returns `url` with any `#...` fragment stripped, suitable for `history.replaceState`.
pub fn scrubbed_url_without_fragment(url: &str) -> &str {
    match url.split_once('#') {
        Some((base, _)) => base,
        None => url,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_secret() -> RoomSecret {
        RoomSecret::from_bytes([0x42u8; 32].to_vec()).unwrap()
    }

    #[test]
    fn invite_fragment_single_and_multi_roundtrip() {
        let sec = sample_secret();
        let bare = encode_invite_fragment(&sec, None);
        assert!(!bare.contains('='));
        let parsed_bare = parse_multi_invite_fragment(&bare, None).unwrap();
        assert_eq!(parsed_bare.secret.as_bytes(), sec.as_bytes());
        assert!(parsed_bare.endpoints.is_empty());

        let named = encode_invite_fragment(&sec, Some("room"));
        assert!(named.starts_with("#room="));
        assert!(parse_multi_invite_fragment(&named, None).is_none());
        let parsed_named = parse_multi_invite_fragment(&named, Some("room")).unwrap();
        assert_eq!(parsed_named.secret.as_bytes(), sec.as_bytes());
        assert!(parsed_named.endpoints.is_empty());

        // Empty endpoints preserves legacy exact output.
        assert_eq!(
            &*encode_multi_invite_fragment(&sec, &[], None).unwrap(),
            &*bare
        );
        assert_eq!(
            &*encode_multi_invite_fragment(&sec, &[], Some("room")).unwrap(),
            &*named
        );

        let eps = vec![
            "wss://relay-a.example/ws".to_string(),
            "https://relay-b.example:8443/api".to_string(),
            "ws://examplehiddenserviceaddress.onion/ws".to_string(),
        ];
        let multi = encode_multi_invite_fragment(&sec, &eps, None).unwrap();
        assert!(multi.starts_with("#s="));
        let parsed_multi = parse_multi_invite_fragment(&multi, None).unwrap();
        assert_eq!(parsed_multi.secret.as_bytes(), sec.as_bytes());
        assert_eq!(parsed_multi.endpoints, eps);
        // Single-secret parser extracts secret from multi-endpoint fragments.
        assert_eq!(
            parse_invite_fragment(&multi, None).unwrap().as_bytes(),
            sec.as_bytes()
        );

        let multi_named = encode_multi_invite_fragment(&sec, &eps, Some("k")).unwrap();
        assert!(multi_named.starts_with("#k="));
        let parsed_mn = parse_multi_invite_fragment(&multi_named, Some("k")).unwrap();
        assert_eq!(parsed_mn.endpoints, eps);
        assert_eq!(
            parse_invite_fragment(&multi_named, Some("k"))
                .unwrap()
                .as_bytes(),
            sec.as_bytes()
        );
        assert!(parse_multi_invite_fragment(&multi_named, None).is_none());
    }

    #[test]
    fn invite_fragment_rejects_invalid_inputs() {
        let sec = sample_secret();
        assert!(encode_multi_invite_fragment(&sec, &[], Some("e")).is_err());
        assert!(encode_multi_invite_fragment(
            &sec,
            &["javascript:alert(1)".to_string()],
            None
        )
        .is_err());
        assert!(encode_multi_invite_fragment(
            &sec,
            &["wss://good.example/\nInjected".to_string()],
            None
        )
        .is_err());
        assert!(encode_multi_invite_fragment(&sec, &["wss://".to_string()], None).is_err());
        let too_many: Vec<String> = (0..=MAX_INVITE_ENDPOINTS)
            .map(|i| format!("wss://op{i}.example/ws"))
            .collect();
        assert!(encode_multi_invite_fragment(&sec, &too_many, None).is_err());

        let b64 = sec.to_b64url();
        // Duplicate secret key rejected.
        assert!(parse_multi_invite_fragment(&format!("#s={}&s={}", &*b64, &*b64), None).is_none());
        // Unknown parameter rejected.
        assert!(parse_multi_invite_fragment(&format!("#s={}&x=1", &*b64), None).is_none());
        // Reserved param name rejected.
        assert!(parse_multi_invite_fragment(&format!("#e={}", &*b64), Some("e")).is_none());
        // Trailing ampersand rejected.
        assert!(parse_multi_invite_fragment(&format!("#s={}&", &*b64), None).is_none());
        // Bare #s=<secret> without &e= rejected when param is None.
        assert!(parse_multi_invite_fragment(&format!("#s={}", &*b64), None).is_none());
        // SSRF / parser differential / cleartext clearnet rejected.
        for bad in [
            "http://192.168.1.1/apply.cgi?action=reboot#",
            "https://good.example\\@evil.example/",
            "https://user:pass@relay.example/ws",
            "ws://relay.example/ws",
            "wss://relay.example/a b",
            "wss://relay.example:99999/ws",
            "wss://relay.example/ws?x=1",
        ] {
            assert!(
                encode_multi_invite_fragment(&sec, &[bad.to_string()], None).is_err(),
                "expected rejection for {bad}"
            );
        }
        // Loopback ws:// and deduplication allowed.
        let dup_eps = vec![
            "ws://127.0.0.1:8080/ws".to_string(),
            "ws://127.0.0.1:8080/ws".to_string(),
            "wss://relay.example/ws".to_string(),
        ];
        let enc = encode_multi_invite_fragment(&sec, &dup_eps, None).unwrap();
        let dec = parse_multi_invite_fragment(&enc, None).unwrap();
        assert_eq!(
            dec.endpoints,
            vec![
                "ws://127.0.0.1:8080/ws".to_string(),
                "wss://relay.example/ws".to_string()
            ]
        );
    }
}
