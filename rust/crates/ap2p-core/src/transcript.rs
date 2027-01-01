use sha2::{Digest, Sha256, Sha512};

/// Length-prefixed SHA-256 transcript hash `T(p_0, ..., p_{k-1})`.
///
/// Each part is prefixed with its byte length encoded as unsigned 32-bit big-endian.
/// Panics only if an input exceeds `u32::MAX` bytes (impossible for wire frames).
pub fn transcript_hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        let len = u32::try_from(part.len()).expect("transcript part exceeds u32::MAX");
        hasher.update(len.to_be_bytes());
        hasher.update(part);
    }
    let out = hasher.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    digest
}

/// Length-prefixed SHA-512 transcript hash used for 60-digit safety numbers.
pub fn transcript_hash_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    for part in parts {
        let len = u32::try_from(part.len()).expect("transcript part exceeds u32::MAX");
        hasher.update(len.to_be_bytes());
        hasher.update(part);
    }
    let out = hasher.finalize();
    let mut digest = [0u8; 64];
    digest.copy_from_slice(&out);
    digest
}
