use core::fmt;
use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey, VerifyingKey,
};
use fips203::ml_kem_1024;
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use fips204::ml_dsa_65;
use fips204::traits::{
    KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier,
};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CoreError;

/// Exact X-Wing label per draft-connolly-cfrg-xwing-kem: `\.//^\`.
const XWING_LABEL: &[u8; 6] = br"\.//^\";

pub const X25519_LEN: usize = 32;
pub const XWING_SEED_LEN: usize = 32;
pub const XWING_PUB_LEN: usize = 1216;
pub const XWING_CT_LEN: usize = 1120;
pub const MLKEM1024_SEED_LEN: usize = 64;
pub const MLKEM1024_PUB_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;
pub const ED25519_PUB_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA65_SEED_LEN: usize = 32;
pub const MLDSA65_PUB_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;

/// Trait supplying explicit CSPRNG bytes to the sans-I/O engine.
pub trait EntropySource {
    fn fill_bytes(&mut self, dest: &mut [u8]);
}

/// Zeroizing 32-byte secret seed wrapper with redacted `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secret32(pub [u8; 32]);

impl fmt::Debug for Secret32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Zeroizing 64-byte secret seed wrapper with redacted `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secret64(pub [u8; 64]);

impl fmt::Debug for Secret64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

// ---- X25519 ----------------------------------------------------------------

pub fn x25519_public(seed: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*seed);
    X25519PublicKey::from(&secret).to_bytes()
}

/// Performs X25519 DH, rejecting low-order public keys whose output is all zeros.
pub fn x25519_dh(seed: &[u8; 32], their_pub: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    let secret = StaticSecret::from(*seed);
    let public = X25519PublicKey::from(*their_pub);
    let shared = secret.diffie_hellman(&public);
    let bytes = shared.to_bytes();
    if bool::from(bytes.ct_eq(&[0u8; 32])) {
        return None;
    }
    Some(Zeroizing::new(bytes))
}

// ---- X-Wing (ML-KEM-768 + X25519) ------------------------------------------

type XWingExpanded = (
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 32]>,
);

fn xwing_expand(seed: &[u8; 32]) -> XWingExpanded {
    let mut xof = Shake256::default();
    Update::update(&mut xof, seed);
    let mut expanded = Zeroizing::new([0u8; 96]);
    xof.finalize_xof().read(&mut expanded[..]);
    let mut d = Zeroizing::new([0u8; 32]);
    let mut z = Zeroizing::new([0u8; 32]);
    let mut sk_x = Zeroizing::new([0u8; 32]);
    d.copy_from_slice(&expanded[0..32]);
    z.copy_from_slice(&expanded[32..64]);
    sk_x.copy_from_slice(&expanded[64..96]);
    (d, z, sk_x)
}

fn xwing_combiner(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    ct_x: &[u8; 32],
    pk_x: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    Digest::update(&mut hasher, ss_m);
    Digest::update(&mut hasher, ss_x);
    Digest::update(&mut hasher, ct_x);
    Digest::update(&mut hasher, pk_x);
    Digest::update(&mut hasher, XWING_LABEL);
    let out = hasher.finalize();
    let mut ss = Zeroizing::new([0u8; 32]);
    ss.copy_from_slice(&out);
    ss
}

pub fn xwing_public(seed: &[u8; 32]) -> [u8; XWING_PUB_LEN] {
    let (d, z, sk_x) = xwing_expand(seed);
    let (ek_m, _dk_m) = ml_kem_768::KG::keygen_from_seed(*d, *z);
    let pk_x = x25519_public(&sk_x);
    let mut pk = [0u8; XWING_PUB_LEN];
    pk[..1184].copy_from_slice(&ek_m.into_bytes());
    pk[1184..].copy_from_slice(&pk_x);
    pk
}

/// Deterministic X-Wing encapsulation using `encap_seed = m(32) || ek_x(32)`.
pub fn xwing_encaps_from_seed(
    pk: &[u8; XWING_PUB_LEN],
    encap_seed: &[u8; 64],
) -> Option<([u8; XWING_CT_LEN], Zeroizing<[u8; 32]>)> {
    let mut pk_m_bytes = [0u8; 1184];
    pk_m_bytes.copy_from_slice(&pk[..1184]);
    let mut pk_x = [0u8; 32];
    pk_x.copy_from_slice(&pk[1184..]);

    let ek_m = ml_kem_768::EncapsKey::try_from_bytes(pk_m_bytes).ok()?;
    let mut m_seed = Zeroizing::new([0u8; 32]);
    let mut ek_x = Zeroizing::new([0u8; 32]);
    m_seed.copy_from_slice(&encap_seed[0..32]);
    ek_x.copy_from_slice(&encap_seed[32..64]);

    let ss_x = x25519_dh(&ek_x, &pk_x)?;
    let ct_x = x25519_public(&ek_x);
    let (ss_m_key, ct_m) = ek_m.encaps_from_seed(&m_seed);
    let ss_m = Zeroizing::new(ss_m_key.into_bytes());

    let mut ct = [0u8; XWING_CT_LEN];
    ct[..1088].copy_from_slice(&ct_m.into_bytes());
    ct[1088..].copy_from_slice(&ct_x);

    let ss = xwing_combiner(&ss_m, &ss_x, &ct_x, &pk_x);
    Some((ct, ss))
}

pub fn xwing_encaps(
    pk: &[u8; XWING_PUB_LEN],
    rng: &mut dyn EntropySource,
) -> Option<([u8; XWING_CT_LEN], Zeroizing<[u8; 32]>)> {
    let mut seed = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut seed[..]);
    xwing_encaps_from_seed(pk, &seed)
}

pub fn xwing_decaps(seed: &[u8; 32], ct: &[u8; XWING_CT_LEN]) -> Option<Zeroizing<[u8; 32]>> {
    let (d, z, sk_x) = xwing_expand(seed);
    let (_ek_m, dk_m) = ml_kem_768::KG::keygen_from_seed(*d, *z);
    let pk_x = x25519_public(&sk_x);

    let mut ct_m_bytes = [0u8; 1088];
    ct_m_bytes.copy_from_slice(&ct[..1088]);
    let mut ct_x = [0u8; 32];
    ct_x.copy_from_slice(&ct[1088..]);

    let ct_m = ml_kem_768::CipherText::try_from_bytes(ct_m_bytes).ok()?;
    let ss_m = Zeroizing::new(dk_m.try_decaps(&ct_m).ok()?.into_bytes());
    let ss_x = x25519_dh(&sk_x, &ct_x)?;
    Some(xwing_combiner(&ss_m, &ss_x, &ct_x, &pk_x))
}

// ---- ML-KEM-1024 -----------------------------------------------------------

pub fn mlkem1024_public(seed: &[u8; MLKEM1024_SEED_LEN]) -> [u8; MLKEM1024_PUB_LEN] {
    let mut d = Zeroizing::new([0u8; 32]);
    let mut z = Zeroizing::new([0u8; 32]);
    d.copy_from_slice(&seed[0..32]);
    z.copy_from_slice(&seed[32..64]);
    let (ek, _dk) = ml_kem_1024::KG::keygen_from_seed(*d, *z);
    ek.into_bytes()
}

pub fn mlkem1024_encaps_from_seed(
    pk: &[u8; MLKEM1024_PUB_LEN],
    m_seed: &[u8; 32],
) -> Option<([u8; MLKEM1024_CT_LEN], Zeroizing<[u8; 32]>)> {
    let ek = ml_kem_1024::EncapsKey::try_from_bytes(*pk).ok()?;
    let (ss, ct) = ek.encaps_from_seed(m_seed);
    Some((ct.into_bytes(), Zeroizing::new(ss.into_bytes())))
}

pub fn mlkem1024_encaps(
    pk: &[u8; MLKEM1024_PUB_LEN],
    rng: &mut dyn EntropySource,
) -> Option<([u8; MLKEM1024_CT_LEN], Zeroizing<[u8; 32]>)> {
    let mut m_seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut m_seed[..]);
    mlkem1024_encaps_from_seed(pk, &m_seed)
}

pub fn mlkem1024_decaps(
    seed: &[u8; MLKEM1024_SEED_LEN],
    ct: &[u8; MLKEM1024_CT_LEN],
) -> Option<Zeroizing<[u8; 32]>> {
    let mut d = Zeroizing::new([0u8; 32]);
    let mut z = Zeroizing::new([0u8; 32]);
    d.copy_from_slice(&seed[0..32]);
    z.copy_from_slice(&seed[32..64]);
    let (_ek, dk) = ml_kem_1024::KG::keygen_from_seed(*d, *z);
    let ct_obj = ml_kem_1024::CipherText::try_from_bytes(*ct).ok()?;
    Some(Zeroizing::new(dk.try_decaps(&ct_obj).ok()?.into_bytes()))
}

// ---- Ed25519 ---------------------------------------------------------------

pub fn ed25519_public(seed: &[u8; 32]) -> [u8; ED25519_PUB_LEN] {
    EdSigningKey::from_bytes(seed).verifying_key().to_bytes()
}

pub fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; ED25519_SIG_LEN] {
    EdSigningKey::from_bytes(seed).sign(msg).to_bytes()
}

pub fn ed25519_verify(pub_bytes: &[u8; 32], msg: &[u8], sig_bytes: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pub_bytes) else {
        return false;
    };
    let sig = EdSignature::from_bytes(sig_bytes);
    vk.verify_strict(msg, &sig).is_ok()
}

// ---- ML-DSA-65 (FIPS 204) --------------------------------------------------

pub fn mldsa65_public(seed: &[u8; MLDSA65_SEED_LEN]) -> [u8; MLDSA65_PUB_LEN] {
    let (pk, _sk) = ml_dsa_65::KG::keygen_from_seed(seed);
    pk.into_bytes()
}

pub fn mldsa65_sign_with_seed(
    key_seed: &[u8; MLDSA65_SEED_LEN],
    sign_seed: &[u8; 32],
    msg: &[u8],
) -> Result<[u8; MLDSA65_SIG_LEN], CoreError> {
    let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(key_seed);
    sk.try_sign_with_seed(sign_seed, msg, &[])
        .map_err(CoreError::CryptoFailure)
}

pub fn mldsa65_sign(
    key_seed: &[u8; MLDSA65_SEED_LEN],
    msg: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<[u8; MLDSA65_SIG_LEN], CoreError> {
    let mut sign_seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut sign_seed[..]);
    mldsa65_sign_with_seed(key_seed, &sign_seed, msg)
}

pub fn mldsa65_verify(
    pub_bytes: &[u8; MLDSA65_PUB_LEN],
    msg: &[u8],
    sig_bytes: &[u8; MLDSA65_SIG_LEN],
) -> bool {
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(*pub_bytes) else {
        return false;
    };
    pk.verify(msg, sig_bytes, &[])
}
