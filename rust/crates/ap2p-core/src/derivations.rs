use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use core::fmt;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::{MailboxRotation, NamespaceConfig};
use crate::error::CoreError;

pub const MIN_SECRET_LEN: usize = 16;
pub const DEFAULT_SECRET_LEN: usize = 32;
pub const PEER_ID_BYTES: usize = 16;
pub const PEER_ID_HEX_LEN: usize = 32;
pub const SECS_PER_DAY: u64 = 86_400;
pub const MIDNIGHT_SKEW_SECS: u64 = 900;

/// Room secret wrapper with `ZeroizeOnDrop` and redacted `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RoomSecret(Vec<u8>);

impl RoomSecret {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, CoreError> {
        if bytes.len() < MIN_SECRET_LEN {
            return Err(CoreError::InvalidSecret);
        }
        Ok(Self(bytes))
    }

    pub fn from_b64url(s: &str) -> Result<Self, CoreError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| CoreError::InvalidSecret)?;
        Self::from_bytes(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn to_b64url(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(&self.0))
    }
}

impl fmt::Debug for RoomSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RoomSecret(<redacted>)")
    }
}

/// Validates a relay peer ID: exactly 32 lowercase ASCII hexadecimal characters.
pub fn is_valid_peer_id(peer_id: &str) -> bool {
    let b = peer_id.as_bytes();
    b.len() == PEER_ID_HEX_LEN
        && b.iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

/// Decodes a validated 32-char lowercase hex peer ID into 16 raw bytes.
pub fn peer_id_bytes(peer_id: &str) -> Result<[u8; PEER_ID_BYTES], CoreError> {
    if !is_valid_peer_id(peer_id) {
        return Err(CoreError::InvalidPeerId);
    }
    let mut out = [0u8; PEER_ID_BYTES];
    let hex = peer_id.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(hex[i * 2]);
        let lo = hex_nibble(hex[i * 2 + 1]);
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> u8 {
    if b.is_ascii_digit() {
        b - b'0'
    } else {
        b - b'a' + 10
    }
}

/// Encodes arbitrary bytes as lowercase hexadecimal.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// HKDF-SHA-256 helper returning a zeroizing byte vector.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new(vec![0u8; len]);
    hk.expand(info, &mut okm)
        .expect("HKDF output length exceeds limit");
    okm
}

/// HKDF-SHA-256 helper returning a zeroizing 32-byte key.
pub fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut okm[..])
        .expect("HKDF 32-byte expand cannot fail");
    okm
}

pub fn derive_room_id(secret: &RoomSecret, cfg: &NamespaceConfig) -> String {
    let raw = hkdf_sha256_32(secret.as_bytes(), cfg.namespace().as_bytes(), b"room/id/v1");
    URL_SAFE_NO_PAD.encode(*raw)
}

pub fn derive_sig_key(
    secret: &RoomSecret,
    cfg: &NamespaceConfig,
    peer_id: &str,
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if !is_valid_peer_id(peer_id) {
        return Err(CoreError::InvalidPeerId);
    }
    let info = format!("room/sig/v1|{peer_id}");
    Ok(hkdf_sha256_32(
        secret.as_bytes(),
        cfg.namespace().as_bytes(),
        info.as_bytes(),
    ))
}

pub fn derive_pubsub_topic(secret: &RoomSecret, cfg: &NamespaceConfig) -> String {
    let raw = hkdf_sha256_32(
        secret.as_bytes(),
        cfg.namespace().as_bytes(),
        b"room/pubsub/v1",
    );
    URL_SAFE_NO_PAD.encode(*raw)
}

/// Returns the active mailbox rotation bucket string for deposits at `unix_epoch_s`.
pub fn mailbox_bucket_for_write(unix_epoch_s: u64, rotation: MailboxRotation) -> String {
    match rotation {
        MailboxRotation::DailyUtc { .. } => (unix_epoch_s / SECS_PER_DAY).to_string(),
        MailboxRotation::Static => "static".to_string(),
    }
}

/// Returns all mailbox rotation buckets to poll at `unix_epoch_s` (oldest to newest),
/// including `b + 1` when within 15 minutes of UTC midnight for clock-skew tolerance.
pub fn mailbox_buckets_for_read(unix_epoch_s: u64, rotation: MailboxRotation) -> Vec<String> {
    match rotation {
        MailboxRotation::Static => vec!["static".to_string()],
        MailboxRotation::DailyUtc { lookback_days } => {
            let today = unix_epoch_s / SECS_PER_DAY;
            let into_day = unix_epoch_s % SECS_PER_DAY;
            let start = today.saturating_sub(u64::from(lookback_days));
            let mut end = today;
            if SECS_PER_DAY - into_day <= MIDNIGHT_SKEW_SECS {
                end = today.saturating_add(1);
            }
            (start..=end).map(|d| d.to_string()).collect()
        }
    }
}

pub fn derive_mailbox_room_id(secret: &RoomSecret, cfg: &NamespaceConfig, bucket: &str) -> String {
    let info = format!("mailbox/id/v1|{bucket}");
    let raw = hkdf_sha256_32(
        secret.as_bytes(),
        cfg.namespace().as_bytes(),
        info.as_bytes(),
    );
    URL_SAFE_NO_PAD.encode(*raw)
}

pub fn derive_mailbox_key(
    secret: &RoomSecret,
    cfg: &NamespaceConfig,
    bucket: &str,
) -> Zeroizing<[u8; 32]> {
    let info = format!("mailbox/blob/v1|{bucket}");
    hkdf_sha256_32(
        secret.as_bytes(),
        cfg.namespace().as_bytes(),
        info.as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn midnight_skew_overlap() {
        let day = 20_000u64;
        let almost_midnight = day * SECS_PER_DAY + (SECS_PER_DAY - 600);
        let buckets = mailbox_buckets_for_read(
            almost_midnight,
            MailboxRotation::DailyUtc { lookback_days: 2 },
        );
        assert_eq!(buckets, vec!["19998", "19999", "20000", "20001"]);
    }
}
