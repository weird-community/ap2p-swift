use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::config::NamespaceConfig;
use crate::error::CoreError;
use crate::pq::EntropySource;
use crate::transcript::transcript_hash;

pub const SEALED_STATE_VERSION: u8 = 1;
const HEADER_LEN: usize = 1 + 12 + 8 + 16; // version + nonce + generation + save_token

/// Tracks the highest persisted generation, save token, and optional slot binding
/// to reject rollbacks, forks, and cross-slot blob swaps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealedStateGuard {
    last_generation: Option<u64>,
    last_save_token: Option<[u8; 16]>,
    slot: Option<String>,
}

impl SealedStateGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn for_slot(slot: impl Into<String>) -> Self {
        Self {
            last_generation: None,
            last_save_token: None,
            slot: Some(slot.into()),
        }
    }

    pub fn with_slot(mut self, slot: impl Into<String>) -> Self {
        self.slot = Some(slot.into());
        self
    }

    pub fn slot(&self) -> Option<&str> {
        self.slot.as_deref()
    }

    pub fn last_generation(&self) -> Option<u64> {
        self.last_generation
    }

    pub fn last_save_token(&self) -> Option<[u8; 16]> {
        self.last_save_token
    }

    pub fn with_expected(generation: u64, save_token: [u8; 16]) -> Self {
        Self {
            last_generation: Some(generation),
            last_save_token: Some(save_token),
            slot: None,
        }
    }
}

fn state_aad(cfg: &NamespaceConfig, slot: Option<&str>, generation: u64) -> [u8; 32] {
    transcript_hash(&[
        cfg.namespace().as_bytes(),
        b"state/v1",
        cfg.storage_prefix().as_bytes(),
        slot.unwrap_or("").as_bytes(),
        &generation.to_be_bytes(),
    ])
}

/// Seals arbitrary serialized state under `storage_key`, bound to `namespace`,
/// `storage_prefix`, a monotonic `generation` counter, and a fresh `save_token`.
pub fn export_sealed_with_entropy(
    cfg: &NamespaceConfig,
    storage_key: &[u8; 32],
    guard: &mut SealedStateGuard,
    plaintext: &[u8],
    nonce_bytes: &[u8; 12],
    save_token: &[u8; 16],
) -> Result<(Vec<u8>, u64, [u8; 16]), CoreError> {
    let next_gen = match guard.last_generation {
        None => 1,
        Some(g) => g.checked_add(1).ok_or(CoreError::CounterOverflow)?,
    };
    let cipher = ChaCha20Poly1305::new_from_slice(storage_key)
        .map_err(|_| CoreError::CryptoFailure("invalid storage key"))?;
    let aad = state_aad(cfg, guard.slot(), next_gen);
    let mut inner = Zeroizing::new(Vec::with_capacity(16 + plaintext.len()));
    inner.extend_from_slice(save_token);
    inner.extend_from_slice(plaintext);

    let ct = cipher
        .encrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: &inner,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::CryptoFailure("state seal failed"))?;

    let mut out = Vec::with_capacity(1 + 12 + 8 + 16 + ct.len());
    out.push(SEALED_STATE_VERSION);
    out.extend_from_slice(nonce_bytes);
    out.extend_from_slice(&next_gen.to_be_bytes());
    out.extend_from_slice(save_token);
    out.extend_from_slice(&ct);

    guard.last_generation = Some(next_gen);
    guard.last_save_token = Some(*save_token);
    Ok((out, next_gen, *save_token))
}

pub fn export_sealed(
    cfg: &NamespaceConfig,
    storage_key: &[u8; 32],
    guard: &mut SealedStateGuard,
    plaintext: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<(Vec<u8>, u64, [u8; 16]), CoreError> {
    let mut nonce = [0u8; 12];
    rng.fill_bytes(&mut nonce);
    let mut save_token = [0u8; 16];
    rng.fill_bytes(&mut save_token);
    export_sealed_with_entropy(cfg, storage_key, guard, plaintext, &nonce, &save_token)
}

/// Opens a sealed state blob, enforcing namespace/prefix binding and strict anti-rollback.
///
/// Rejects any blob whose `generation` is less than `expected_min_generation` (or equal
/// with a different `save_token`, detecting forked writers).
pub fn import_sealed(
    cfg: &NamespaceConfig,
    storage_key: &[u8; 32],
    blob: &[u8],
    expected: &SealedStateGuard,
) -> Result<(Zeroizing<Vec<u8>>, SealedStateGuard), CoreError> {
    if blob.len() < HEADER_LEN + 16 || blob[0] != SEALED_STATE_VERSION {
        return Err(CoreError::SealedStateRejected("invalid header"));
    }
    let nonce: [u8; 12] = blob[1..13]
        .try_into()
        .map_err(|_| CoreError::SealedStateRejected("bad nonce"))?;
    let gen_bytes: [u8; 8] = blob[13..21]
        .try_into()
        .map_err(|_| CoreError::SealedStateRejected("bad generation"))?;
    let generation = u64::from_be_bytes(gen_bytes);
    let header_token: [u8; 16] = blob[21..37]
        .try_into()
        .map_err(|_| CoreError::SealedStateRejected("bad save token"))?;

    if let Some(min_gen) = expected.last_generation {
        if generation < min_gen {
            return Err(CoreError::SealedStateRejected("rollback detected"));
        }
        if generation == min_gen {
            if let Some(tok) = expected.last_save_token {
                if !bool::from(header_token.ct_eq(&tok)) {
                    return Err(CoreError::SealedStateRejected("concurrent fork detected"));
                }
            }
        }
    }

    let cipher = ChaCha20Poly1305::new_from_slice(storage_key)
        .map_err(|_| CoreError::CryptoFailure("invalid storage key"))?;
    let aad = state_aad(cfg, expected.slot(), generation);
    let inner = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &blob[37..],
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::SealedStateRejected("authentication failed"))?,
    );
    if inner.len() < 16 || !bool::from(inner[..16].ct_eq(&header_token)) {
        return Err(CoreError::SealedStateRejected("save token mismatch"));
    }

    let plain = Zeroizing::new(inner[16..].to_vec());
    let mut next_guard = SealedStateGuard::with_expected(generation, header_token);
    if let Some(ref s) = expected.slot {
        next_guard.slot = Some(s.clone());
    }
    Ok((plain, next_guard))
}
