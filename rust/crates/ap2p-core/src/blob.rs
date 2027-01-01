//! Encrypted Merkle blob streaming (`AP2B` v1), IPFS CIDv1/CARv1 packing,
//! and live DataChannel file-transfer framing (`AP2F` v1).
//!
//! Pure sans-I/O implementation with zero new dependencies and strict input
//! bounds. Every received block or chunk is authenticated against its CIDv1
//! digest or Merkle root before reassembly or AEAD decryption.

use core::fmt;
use std::collections::{HashMap, HashSet};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::derivations::{is_valid_peer_id, to_hex};
use crate::error::CoreError;

/// Domain-separated AAD prefix for `AP2B` v1 encrypted chunks.
pub const AP2B_AAD_PREFIX: &[u8] = b"ap2b-v1\0";
/// 4-byte ASCII magic identifying `AP2F` v1 live DataChannel file-transfer frames.
pub const AP2F_MAGIC: [u8; 4] = *b"AP2F";
/// Current `AP2F` wire format version.
pub const AP2F_VERSION: u8 = 0x01;
/// Flag indicating a 16-byte `target_peer` precedes the frame body.
pub const AP2F_FLAG_HAS_TARGET_PEER: u8 = 0x01;
/// Minimum `AP2F` frame header size in bytes (without `target_peer`).
pub const AP2F_MIN_HEADER_LEN: usize = 31;

/// Minimum allowed plaintext chunk size (4 KiB).
pub const MIN_CHUNK_SIZE: u32 = 4_096;
/// Default plaintext chunk size (64 KiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 65_536;
/// Maximum allowed plaintext chunk size (1 MiB).
pub const MAX_CHUNK_SIZE: u32 = 1_048_576;
/// ChaCha20-Poly1305 authentication tag length.
pub const AEAD_TAG_LEN: usize = 16;
/// Ephemeral blob encryption key length (256-bit).
pub const BLOB_KEY_LEN: usize = 32;
/// Random nonce prefix length combined with `u32be(chunk_index)`.
pub const BLOB_NONCE_PREFIX_LEN: usize = 8;
/// Combined `key(32) || nonce_prefix(8)` length encoded inside `BlobDescriptor.key`.
pub const BLOB_COMBINED_KEY_LEN: usize = BLOB_KEY_LEN + BLOB_NONCE_PREFIX_LEN;
/// Maximum total plaintext blob size (256 MiB).
pub const MAX_BLOB_SIZE: u64 = 256 * 1024 * 1024;
/// Maximum number of chunks in a single manifest.
pub const MAX_BLOB_CHUNKS: usize = 65_536;
/// Default maximum CARv1 archive size accepted during unpack (64 MiB).
pub const MAX_CAR_BYTES: usize = 64 * 1024 * 1024;
/// Maximum serialized block length inside a CARv1 stream.
pub const MAX_CAR_BLOCK_LEN: usize = MAX_CHUNK_SIZE as usize + 4_096;
/// Maximum JSON capability descriptor length.
pub const MAX_DESCRIPTOR_BYTES: usize = 4_096;
/// Maximum `url` length inside a `BlobDescriptor`.
pub const MAX_BLOB_URL_LEN: usize = 512;
/// Maximum Merkle proof depth accepted.
pub const MAX_MERKLE_PROOF_DEPTH: usize = 32;
/// Binary length of a raw SHA-256 CIDv1 (`0x01 0x55 0x12 0x20 <32B>`).
pub const CIDV1_RAW_LEN: usize = 36;

const CID_VERSION_1: u8 = 0x01;
const CID_CODEC_RAW: u8 = 0x55;
const MULTIHASH_SHA2_256: u8 = 0x12;
const MULTIHASH_SHA2_256_LEN: u8 = 0x20;
const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Zeroizing wrapper holding a 256-bit AEAD key and 64-bit nonce prefix.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BlobKey {
    key: [u8; BLOB_KEY_LEN],
    nonce_prefix: [u8; BLOB_NONCE_PREFIX_LEN],
}

impl BlobKey {
    pub fn from_parts(key: [u8; BLOB_KEY_LEN], nonce_prefix: [u8; BLOB_NONCE_PREFIX_LEN]) -> Self {
        Self { key, nonce_prefix }
    }

    pub fn from_combined(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != BLOB_COMBINED_KEY_LEN {
            return Err(CoreError::InvalidKeyMaterial);
        }
        let mut key = [0u8; BLOB_KEY_LEN];
        let mut nonce_prefix = [0u8; BLOB_NONCE_PREFIX_LEN];
        key.copy_from_slice(&bytes[..BLOB_KEY_LEN]);
        nonce_prefix.copy_from_slice(&bytes[BLOB_KEY_LEN..]);
        Ok(Self { key, nonce_prefix })
    }

    pub fn from_b64url(s: &str) -> Result<Self, CoreError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| CoreError::InvalidKeyMaterial)?;
        Self::from_combined(&bytes)
    }

    pub fn to_combined(&self) -> [u8; BLOB_COMBINED_KEY_LEN] {
        let mut out = [0u8; BLOB_COMBINED_KEY_LEN];
        out[..BLOB_KEY_LEN].copy_from_slice(&self.key);
        out[BLOB_KEY_LEN..].copy_from_slice(&self.nonce_prefix);
        out
    }

    pub fn to_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.to_combined())
    }

    pub fn key_bytes(&self) -> &[u8; BLOB_KEY_LEN] {
        &self.key
    }

    pub fn nonce_prefix(&self) -> &[u8; BLOB_NONCE_PREFIX_LEN] {
        &self.nonce_prefix
    }
}

impl fmt::Debug for BlobKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlobKey(<redacted>)")
    }
}

/// Validates a plaintext chunk size.
pub fn validate_chunk_size(chunk_size: u32) -> Result<u32, CoreError> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(CoreError::InvalidInput(
            "chunk_size must be between 4096 and 1048576 bytes",
        ));
    }
    Ok(chunk_size)
}

/// Expected number of encrypted chunks for a blob of `total_size` plaintext bytes.
/// Even a 0-byte file produces 1 authenticated chunk so EOF is cryptographically bound.
pub fn expected_chunk_count(total_size: u64, chunk_size: u32) -> Result<usize, CoreError> {
    let cs = validate_chunk_size(chunk_size)? as u64;
    if total_size > MAX_BLOB_SIZE {
        return Err(CoreError::PayloadTooLarge);
    }
    let count = if total_size == 0 {
        1
    } else {
        total_size.div_ceil(cs)
    };
    if count > MAX_BLOB_CHUNKS as u64 {
        return Err(CoreError::PayloadTooLarge);
    }
    Ok(count as usize)
}

fn chunk_nonce(prefix: &[u8; BLOB_NONCE_PREFIX_LEN], index: u32) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(prefix);
    n[8..12].copy_from_slice(&index.to_be_bytes());
    n
}

fn chunk_aad(chunk_size: u32, total_size: u64, index: u32, is_last: bool) -> [u8; 25] {
    let mut aad = [0u8; 25];
    aad[..8].copy_from_slice(AP2B_AAD_PREFIX);
    aad[8..12].copy_from_slice(&chunk_size.to_be_bytes());
    aad[12..20].copy_from_slice(&total_size.to_be_bytes());
    aad[20..24].copy_from_slice(&index.to_be_bytes());
    aad[24] = u8::from(is_last);
    aad
}

/// Encrypts a single plaintext chunk with ChaCha20-Poly1305.
pub fn encrypt_chunk(
    blob_key: &BlobKey,
    chunk_size: u32,
    total_size: u64,
    index: u32,
    is_last: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    validate_chunk_size(chunk_size)?;
    if total_size > MAX_BLOB_SIZE || plaintext.len() > chunk_size as usize {
        return Err(CoreError::PayloadTooLarge);
    }
    let expected = expected_chunk_count(total_size, chunk_size)?;
    if index as usize >= expected {
        return Err(CoreError::InvalidInput("chunk index out of range"));
    }
    if is_last != (index as usize + 1 == expected) {
        return Err(CoreError::InvalidInput("is_last flag mismatch"));
    }
    let cipher = ChaCha20Poly1305::new(blob_key.key_bytes().into());
    let nonce_bytes = chunk_nonce(blob_key.nonce_prefix(), index);
    let aad = chunk_aad(chunk_size, total_size, index, is_last);
    cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::CryptoFailure("blob chunk encrypt failed"))
}

/// Decrypts and authenticates a single encrypted chunk.
pub fn decrypt_chunk(
    blob_key: &BlobKey,
    chunk_size: u32,
    total_size: u64,
    index: u32,
    is_last: bool,
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    validate_chunk_size(chunk_size).ok()?;
    let expected = expected_chunk_count(total_size, chunk_size).ok()?;
    if index as usize >= expected || is_last != (index as usize + 1 == expected) {
        return None;
    }
    if ciphertext.len() < AEAD_TAG_LEN || ciphertext.len() > chunk_size as usize + AEAD_TAG_LEN {
        return None;
    }
    let cipher = ChaCha20Poly1305::new(blob_key.key_bytes().into());
    let nonce_bytes = chunk_nonce(blob_key.nonce_prefix(), index);
    let aad = chunk_aad(chunk_size, total_size, index, is_last);
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .ok()?;
    let expected_len = if total_size == 0 {
        0
    } else if is_last {
        let rem = total_size % chunk_size as u64;
        if rem == 0 {
            chunk_size as usize
        } else {
            rem as usize
        }
    } else {
        chunk_size as usize
    };
    if pt.len() != expected_len {
        return None;
    }
    Some(pt)
}

// ---------------------------------------------------------------------------
// Domain-separated binary SHA-256 Merkle tree (odd nodes promoted, never duplicated)
// ---------------------------------------------------------------------------

/// One step in a Merkle inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProofStep {
    pub sibling: [u8; 32],
    pub is_right: bool,
}

impl Serialize for MerkleProofStep {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("MerkleProofStep", 2)?;
        s.serialize_field("sibling", &self.sibling.as_slice())?;
        s.serialize_field("is_right", &self.is_right)?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for MerkleProofStep {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        let o = v
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("expected object"))?;
        let arr = o
            .get("sibling")
            .and_then(Value::as_array)
            .ok_or_else(|| serde::de::Error::custom("missing sibling"))?;
        if arr.len() != 32 {
            return Err(serde::de::Error::custom("sibling must be 32 bytes"));
        }
        let mut sibling = [0u8; 32];
        for (i, item) in arr.iter().enumerate() {
            let b = item
                .as_u64()
                .ok_or_else(|| serde::de::Error::custom("invalid byte"))?;
            sibling[i] = u8::try_from(b).map_err(|_| serde::de::Error::custom("invalid byte"))?;
        }
        let is_right = o
            .get("is_right")
            .and_then(Value::as_bool)
            .ok_or_else(|| serde::de::Error::custom("missing is_right"))?;
        Ok(Self { sibling, is_right })
    }
}

fn merkle_leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    h.finalize().into()
}

fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn merkle_empty_root() -> [u8; 32] {
    Sha256::digest(b"ap2b-v1-empty").into()
}

/// Computes the domain-separated binary Merkle root over encrypted chunk byte slices.
pub fn merkle_root_slices(leaves: &[&[u8]]) -> [u8; 32] {
    if leaves.is_empty() {
        return merkle_empty_root();
    }
    let mut level: Vec<[u8; 32]> = leaves.iter().map(|l| merkle_leaf_hash(l)).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(merkle_node_hash(&level[i], &level[i + 1]));
            } else {
                next.push(level[i]);
            }
            i += 2;
        }
        level = next;
    }
    level[0]
}

/// Computes the domain-separated binary Merkle root over encrypted chunk blocks.
pub fn merkle_root(leaves: &[Vec<u8>]) -> [u8; 32] {
    let refs: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
    merkle_root_slices(&refs)
}

/// Generates a Merkle inclusion proof for leaf `index`.
pub fn merkle_proof(leaves: &[Vec<u8>], index: usize) -> Result<Vec<MerkleProofStep>, CoreError> {
    if leaves.is_empty() || index >= leaves.len() {
        return Err(CoreError::InvalidInput("merkle leaf index out of range"));
    }
    let mut level: Vec<[u8; 32]> = leaves.iter().map(|l| merkle_leaf_hash(l)).collect();
    let mut idx = index;
    let mut proof = Vec::new();
    while level.len() > 1 {
        if idx % 2 == 0 {
            if idx + 1 < level.len() {
                proof.push(MerkleProofStep {
                    sibling: level[idx + 1],
                    is_right: true,
                });
            }
        } else {
            proof.push(MerkleProofStep {
                sibling: level[idx - 1],
                is_right: false,
            });
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(merkle_node_hash(&level[i], &level[i + 1]));
            } else {
                next.push(level[i]);
            }
            i += 2;
        }
        level = next;
        idx /= 2;
    }
    Ok(proof)
}

/// Verifies a leaf's Merkle inclusion proof against `expected_root` in constant time.
pub fn verify_merkle_proof(
    leaf_bytes: &[u8],
    proof: &[MerkleProofStep],
    expected_root: &[u8; 32],
) -> bool {
    if proof.len() > MAX_MERKLE_PROOF_DEPTH {
        return false;
    }
    let mut acc = merkle_leaf_hash(leaf_bytes);
    for step in proof {
        acc = if step.is_right {
            merkle_node_hash(&acc, &step.sibling)
        } else {
            merkle_node_hash(&step.sibling, &acc)
        };
    }
    bool::from(acc.ct_eq(expected_root))
}

/// Encodes a Merkle proof into compact wire bytes: `proof_len` copies of `[is_right(1) || sibling(32)]`.
pub fn encode_merkle_proof(proof: &[MerkleProofStep]) -> Result<Vec<u8>, CoreError> {
    if proof.len() > MAX_MERKLE_PROOF_DEPTH {
        return Err(CoreError::PayloadTooLarge);
    }
    let mut out = Vec::with_capacity(proof.len() * 33);
    for step in proof {
        out.push(u8::from(step.is_right));
        out.extend_from_slice(&step.sibling);
    }
    Ok(out)
}

/// Decodes compact Merkle proof bytes.
pub fn decode_merkle_proof(bytes: &[u8]) -> Option<Vec<MerkleProofStep>> {
    if bytes.len() % 33 != 0 {
        return None;
    }
    let count = bytes.len() / 33;
    if count > MAX_MERKLE_PROOF_DEPTH {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for chunk in bytes.chunks_exact(33) {
        let is_right = match chunk[0] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let mut sibling = [0u8; 32];
        sibling.copy_from_slice(&chunk[1..]);
        out.push(MerkleProofStep { sibling, is_right });
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// IPFS CIDv1 (raw codec 0x55, sha2-256 multihash) & RFC 4648 base32lower
// ---------------------------------------------------------------------------

/// Computes the 36-byte binary CIDv1 (`raw`, `sha2-256`) for `data`.
pub fn cidv1_raw_from_bytes(data: &[u8]) -> [u8; CIDV1_RAW_LEN] {
    let digest = Sha256::digest(data);
    let mut cid = [0u8; CIDV1_RAW_LEN];
    cid[0] = CID_VERSION_1;
    cid[1] = CID_CODEC_RAW;
    cid[2] = MULTIHASH_SHA2_256;
    cid[3] = MULTIHASH_SHA2_256_LEN;
    cid[4..].copy_from_slice(&digest);
    cid
}

/// Constant-time check that `data` hashes to raw SHA-256 CIDv1 `cid`.
pub fn cidv1_verify_bytes(cid: &[u8], data: &[u8]) -> bool {
    if cid.len() != CIDV1_RAW_LEN
        || cid[0] != CID_VERSION_1
        || cid[1] != CID_CODEC_RAW
        || cid[2] != MULTIHASH_SHA2_256
        || cid[3] != MULTIHASH_SHA2_256_LEN
    {
        return false;
    }
    let digest = Sha256::digest(data);
    bool::from(digest.as_slice().ct_eq(&cid[4..]))
}

/// Encodes a 36-byte raw CIDv1 as multibase `'b'` + lowercase RFC 4648 base32 without padding.
pub fn cidv1_to_base32(cid: &[u8; CIDV1_RAW_LEN]) -> String {
    let mut out = String::with_capacity(1 + (CIDV1_RAW_LEN * 8).div_ceil(5));
    out.push('b');
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in cid {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((acc << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

/// Strictly parses a multibase `'b'` lowercase base32 raw SHA-256 CIDv1 string.
pub fn cidv1_from_base32(s: &str) -> Result<[u8; CIDV1_RAW_LEN], CoreError> {
    let rest = s
        .strip_prefix('b')
        .ok_or(CoreError::InvalidInput("cid must use multibase 'b' prefix"))?;
    if rest.len() != (CIDV1_RAW_LEN * 8).div_ceil(5) {
        return Err(CoreError::InvalidInput("invalid cid length"));
    }
    let mut out = [0u8; CIDV1_RAW_LEN];
    let mut out_idx = 0usize;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for ch in rest.bytes() {
        let val = match ch {
            b'a'..=b'z' => (ch - b'a') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => return Err(CoreError::InvalidInput("invalid base32 character in cid")),
        };
        acc = (acc << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if out_idx >= CIDV1_RAW_LEN {
                return Err(CoreError::InvalidInput("cid overflow"));
            }
            out[out_idx] = ((acc >> bits) & 0xff) as u8;
            out_idx += 1;
        }
    }
    // Enforce zero trailing padding bits for canonical base32 encoding.
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        return Err(CoreError::InvalidInput("non-canonical base32 padding bits"));
    }
    if out_idx != CIDV1_RAW_LEN
        || out[0] != CID_VERSION_1
        || out[1] != CID_CODEC_RAW
        || out[2] != MULTIHASH_SHA2_256
        || out[3] != MULTIHASH_SHA2_256_LEN
    {
        return Err(CoreError::InvalidInput(
            "cid must be CIDv1 raw (0x55) sha2-256",
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// CARv1 framing (canonical unsigned LEB128 + DAG-CBOR header + CID-verified blocks)
// ---------------------------------------------------------------------------

fn write_uvarint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push(((n as u8) & 0x7f) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn read_uvarint(data: &[u8], pos: &mut usize) -> Result<u64, CoreError> {
    let mut val: u64 = 0;
    let mut shift: u32 = 0;
    for i in 0..10 {
        let &b = data
            .get(*pos)
            .ok_or(CoreError::InvalidInput("truncated car varint"))?;
        *pos += 1;
        if i == 9 && b > 0x01 {
            return Err(CoreError::InvalidInput("car varint overflow"));
        }
        val |= ((b & 0x7f) as u64) << shift;
        if b < 0x80 {
            // Reject non-canonical overlong varints.
            if i > 0 && b == 0 {
                return Err(CoreError::InvalidInput("non-canonical car varint"));
            }
            return Ok(val);
        }
        shift += 7;
    }
    Err(CoreError::InvalidInput("car varint too long"))
}

/// Deterministic DAG-CBOR header: `{"roots": [Tag(42, 0x00 || root_cid)], "version": 1}`.
fn encode_car_header(roots: &[[u8; CIDV1_RAW_LEN]]) -> Result<Vec<u8>, CoreError> {
    if roots.is_empty() || roots.len() > 16 {
        return Err(CoreError::InvalidInput("car must specify 1..=16 roots"));
    }
    let mut h = Vec::with_capacity(64 * roots.len());
    h.push(0xa2); // map(2)
    h.push(0x65); // text(5)
    h.extend_from_slice(b"roots");
    h.push(0x80 | (roots.len() as u8)); // array(len)
    for r in roots {
        h.push(0xd8); // tag(42)
        h.push(42);
        h.push(0x58); // bytes(1-byte len)
        h.push((CIDV1_RAW_LEN + 1) as u8);
        h.push(0x00); // multibase identity prefix for CBOR CID link
        h.extend_from_slice(r);
    }
    h.push(0x67); // text(7)
    h.extend_from_slice(b"version");
    h.push(0x01); // uint(1)
    Ok(h)
}

fn decode_car_header(header: &[u8]) -> Result<Vec<[u8; CIDV1_RAW_LEN]>, CoreError> {
    let mut pos = 0usize;
    let map_hdr = *header
        .get(pos)
        .ok_or(CoreError::InvalidInput("empty car header"))?;
    pos += 1;
    if map_hdr != 0xa2 {
        return Err(CoreError::InvalidInput("car header must be a 2-entry map"));
    }
    let mut roots: Option<Vec<[u8; CIDV1_RAW_LEN]>> = None;
    let mut version: Option<u8> = None;

    for _ in 0..2 {
        let key_hdr = *header
            .get(pos)
            .ok_or(CoreError::InvalidInput("truncated car header key"))?;
        pos += 1;
        if !(0x60..=0x77).contains(&key_hdr) {
            return Err(CoreError::InvalidInput("invalid car header key type"));
        }
        let klen = (key_hdr & 0x1f) as usize;
        let kbytes = header
            .get(pos..pos + klen)
            .ok_or(CoreError::InvalidInput("truncated car header key bytes"))?;
        pos += klen;
        match kbytes {
            b"roots" => {
                if roots.is_some() {
                    return Err(CoreError::InvalidInput("duplicate roots in car header"));
                }
                let arr_hdr = *header
                    .get(pos)
                    .ok_or(CoreError::InvalidInput("truncated car roots array"))?;
                pos += 1;
                if !(0x81..=0x90).contains(&arr_hdr) {
                    return Err(CoreError::InvalidInput("car roots must contain 1..=16 CIDs"));
                }
                let count = (arr_hdr & 0x1f) as usize;
                let mut list = Vec::with_capacity(count);
                for _ in 0..count {
                    let tag = header
                        .get(pos..pos + 4)
                        .ok_or(CoreError::InvalidInput("truncated car root cid"))?;
                    if tag != [0xd8, 42, 0x58, (CIDV1_RAW_LEN + 1) as u8] {
                        return Err(CoreError::InvalidInput("invalid car root cid tag"));
                    }
                    pos += 4;
                    if *header
                        .get(pos)
                        .ok_or(CoreError::InvalidInput("missing car cid identity byte"))?
                        != 0x00
                    {
                        return Err(CoreError::InvalidInput("car cid link missing 0x00 prefix"));
                    }
                    pos += 1;
                    let raw = header
                        .get(pos..pos + CIDV1_RAW_LEN)
                        .ok_or(CoreError::InvalidInput("truncated car cid bytes"))?;
                    pos += CIDV1_RAW_LEN;
                    if raw[0] != CID_VERSION_1
                        || raw[1] != CID_CODEC_RAW
                        || raw[2] != MULTIHASH_SHA2_256
                        || raw[3] != MULTIHASH_SHA2_256_LEN
                    {
                        return Err(CoreError::InvalidInput(
                            "car root must be CIDv1 raw sha2-256",
                        ));
                    }
                    let mut arr = [0u8; CIDV1_RAW_LEN];
                    arr.copy_from_slice(raw);
                    list.push(arr);
                }
                roots = Some(list);
            }
            b"version" => {
                if version.is_some() {
                    return Err(CoreError::InvalidInput("duplicate version in car header"));
                }
                let v = *header
                    .get(pos)
                    .ok_or(CoreError::InvalidInput("truncated car version"))?;
                pos += 1;
                if v != 0x01 {
                    return Err(CoreError::InvalidInput("unsupported car version"));
                }
                version = Some(v);
            }
            _ => return Err(CoreError::InvalidInput("unexpected car header key")),
        }
    }
    if pos != header.len() || version != Some(1) {
        return Err(CoreError::InvalidInput("invalid car header trailing bytes"));
    }
    roots.ok_or(CoreError::InvalidInput("missing roots in car header"))
}

/// Verified block stored inside a CARv1 archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarBlock {
    pub cid: [u8; CIDV1_RAW_LEN],
    pub data: Vec<u8>,
}

/// Verified CARv1 archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarArchive {
    pub roots: Vec<[u8; CIDV1_RAW_LEN]>,
    pub blocks: Vec<CarBlock>,
}

/// Packs `roots` and `blocks` into a canonical CARv1 byte stream, verifying each
/// block matches its claimed raw SHA-256 CIDv1 before emitting.
pub fn pack_car_v1(roots: &[[u8; CIDV1_RAW_LEN]], blocks: &[CarBlock]) -> Result<Vec<u8>, CoreError> {
    if blocks.is_empty() || blocks.len() > MAX_BLOB_CHUNKS + 1 {
        return Err(CoreError::InvalidInput("car block count out of bounds"));
    }
    let header = encode_car_header(roots)?;
    let mut out = Vec::with_capacity(header.len() + 64 * blocks.len());
    write_uvarint(header.len() as u64, &mut out);
    out.extend_from_slice(&header);
    for blk in blocks {
        if blk.data.len() > MAX_CAR_BLOCK_LEN {
            return Err(CoreError::PayloadTooLarge);
        }
        if !cidv1_verify_bytes(&blk.cid, &blk.data) {
            return Err(CoreError::InvalidInput("block digest does not match cid"));
        }
        let section_len = (CIDV1_RAW_LEN + blk.data.len()) as u64;
        write_uvarint(section_len, &mut out);
        out.extend_from_slice(&blk.cid);
        out.extend_from_slice(&blk.data);
    }
    Ok(out)
}

/// Unpacks and cryptographically verifies every block in a CARv1 stream against
/// its CIDv1 SHA-256 digest.
pub fn unpack_car_v1(
    car_bytes: &[u8],
    max_car_bytes: usize,
    max_blocks: usize,
    max_block_len: usize,
) -> Result<CarArchive, CoreError> {
    if car_bytes.len() > max_car_bytes {
        return Err(CoreError::PayloadTooLarge);
    }
    let mut pos = 0usize;
    let hlen = usize::try_from(read_uvarint(car_bytes, &mut pos)?)
        .map_err(|_| CoreError::PayloadTooLarge)?;
    if hlen == 0 || hlen > 4_096 {
        return Err(CoreError::InvalidInput("invalid car header length"));
    }
    let hslice = car_bytes
        .get(pos..pos + hlen)
        .ok_or(CoreError::InvalidInput("truncated car header"))?;
    pos += hlen;
    let roots = decode_car_header(hslice)?;
    let mut blocks = Vec::new();
    let mut seen_cids: HashSet<[u8; CIDV1_RAW_LEN]> = HashSet::new();
    while pos < car_bytes.len() {
        if blocks.len() >= max_blocks {
            return Err(CoreError::PayloadTooLarge);
        }
        let sec_len = usize::try_from(read_uvarint(car_bytes, &mut pos)?)
            .map_err(|_| CoreError::PayloadTooLarge)?;
        if sec_len < CIDV1_RAW_LEN || sec_len - CIDV1_RAW_LEN > max_block_len {
            return Err(CoreError::PayloadTooLarge);
        }
        if sec_len == CIDV1_RAW_LEN {
            return Err(CoreError::InvalidInput("empty car block"));
        }
        let sec = car_bytes
            .get(pos..pos + sec_len)
            .ok_or(CoreError::InvalidInput("truncated car block section"))?;
        pos += sec_len;
        let cid_slice = &sec[..CIDV1_RAW_LEN];
        let data = &sec[CIDV1_RAW_LEN..];
        if !cidv1_verify_bytes(cid_slice, data) {
            return Err(CoreError::CryptoFailure("car block cid digest mismatch"));
        }
        let mut cid = [0u8; CIDV1_RAW_LEN];
        cid.copy_from_slice(cid_slice);
        if !seen_cids.insert(cid) {
            return Err(CoreError::InvalidInput("duplicate car block cid"));
        }
        blocks.push(CarBlock {
            cid,
            data: data.to_vec(),
        });
    }
    if blocks.is_empty() {
        return Err(CoreError::InvalidInput("car archive contains no blocks"));
    }
    if !seen_cids.contains(&roots[0]) {
        return Err(CoreError::InvalidInput("car root missing from blocks"));
    }
    Ok(CarArchive { roots, blocks })
}

// ---------------------------------------------------------------------------
// Manifest & capability descriptor
// ---------------------------------------------------------------------------

/// Manifest block stored at the CARv1 root CID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobManifest {
    pub v: u8,
    pub chunk_size: u32,
    pub size: u64,
    pub merkle_root: String,
    pub chunks: Vec<String>,
}

impl Serialize for BlobManifest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("BlobManifest", 5)?;
        s.serialize_field("v", &self.v)?;
        s.serialize_field("chunk_size", &self.chunk_size)?;
        s.serialize_field("size", &self.size)?;
        s.serialize_field("merkle_root", &self.merkle_root)?;
        s.serialize_field("chunks", &self.chunks)?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for BlobManifest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        let o = v
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("expected object"))?;
        let ver_raw = o
            .get("v")
            .and_then(Value::as_u64)
            .ok_or_else(|| serde::de::Error::custom("missing v"))?;
        let ver = u8::try_from(ver_raw).map_err(|_| serde::de::Error::custom("invalid v"))?;
        let cs_raw = o
            .get("chunk_size")
            .and_then(Value::as_u64)
            .ok_or_else(|| serde::de::Error::custom("missing chunk_size"))?;
        let chunk_size =
            u32::try_from(cs_raw).map_err(|_| serde::de::Error::custom("invalid chunk_size"))?;
        let size = o
            .get("size")
            .and_then(Value::as_u64)
            .ok_or_else(|| serde::de::Error::custom("missing size"))?;
        let merkle_root = o
            .get("merkle_root")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| serde::de::Error::custom("missing merkle_root"))?;
        let chunks_arr = o
            .get("chunks")
            .and_then(Value::as_array)
            .ok_or_else(|| serde::de::Error::custom("missing chunks"))?;
        let mut chunks = Vec::with_capacity(chunks_arr.len());
        for item in chunks_arr {
            chunks.push(
                item.as_str()
                    .ok_or_else(|| serde::de::Error::custom("invalid chunk cid"))?
                    .to_string(),
            );
        }
        Ok(Self {
            v: ver,
            chunk_size,
            size,
            merkle_root,
            chunks,
        })
    }
}

impl BlobManifest {
    pub fn validate(&self) -> Result<[u8; 32], CoreError> {
        if self.v != 1 {
            return Err(CoreError::InvalidInput("manifest version must be 1"));
        }
        let expected = expected_chunk_count(self.size, self.chunk_size)?;
        if self.chunks.len() != expected {
            return Err(CoreError::InvalidInput("manifest chunk count mismatch"));
        }
        let root_vec = URL_SAFE_NO_PAD
            .decode(&self.merkle_root)
            .map_err(|_| CoreError::InvalidInput("invalid manifest merkle_root encoding"))?;
        let root: [u8; 32] = root_vec
            .try_into()
            .map_err(|_| CoreError::InvalidInput("manifest merkle_root must be 32 bytes"))?;
        for cid in &self.chunks {
            cidv1_from_base32(cid)?;
        }
        Ok(root)
    }

    pub fn to_canonical_json(&self) -> Result<Vec<u8>, CoreError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| CoreError::InvalidInput("manifest encode failed"))
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, CoreError> {
        let m: Self =
            serde_json::from_slice(bytes).map_err(|_| CoreError::InvalidInput("bad manifest"))?;
        m.validate()?;
        Ok(m)
    }
}

/// Validates an optional capability descriptor `url`.
/// Only `https://` is permitted globally; `http://` is permitted solely for
/// `.onion`, `localhost`, `127.0.0.1`, or `::1`. Rejects userinfo, `#`, `\`,
/// whitespace, and non-ASCII characters.
pub fn validate_blob_url(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_BLOB_URL_LEN {
        return false;
    }
    if !raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return false;
    }
    if raw.contains('\\') || raw.contains('#') {
        return false;
    }
    let lower = raw.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if lower.starts_with("http://") {
        let host = if let Some(after) = authority.strip_prefix('[') {
            after.split(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        let host = host.trim_end_matches('.');
        return host.ends_with(".onion")
            || host == "localhost"
            || host == "127.0.0.1"
            || host == "::1";
    }
    true
}

/// Capability descriptor shared over E2E `Room` or `Mailbox` channels.
#[derive(Clone, PartialEq, Eq)]
pub struct BlobDescriptor {
    pub v: u8,
    pub cid: String,
    pub key: String,
    pub size: u64,
    pub merkle_root: String,
    pub chunk_size: u32,
    pub url: Option<String>,
}

impl Serialize for BlobDescriptor {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = 6 + usize::from(self.url.is_some());
        let mut s = serializer.serialize_struct("BlobDescriptor", len)?;
        s.serialize_field("v", &self.v)?;
        s.serialize_field("cid", &self.cid)?;
        s.serialize_field("key", &self.key)?;
        s.serialize_field("size", &self.size)?;
        s.serialize_field("merkle_root", &self.merkle_root)?;
        s.serialize_field("chunk_size", &self.chunk_size)?;
        if let Some(ref url) = self.url {
            s.serialize_field("url", url)?;
        }
        s.end()
    }
}

impl<'de> Deserialize<'de> for BlobDescriptor {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        let o = v
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("expected object"))?;
        let ver_raw = o
            .get("v")
            .and_then(Value::as_u64)
            .ok_or_else(|| serde::de::Error::custom("missing v"))?;
        let ver = u8::try_from(ver_raw).map_err(|_| serde::de::Error::custom("invalid v"))?;
        let req_str = |k: &str| {
            o.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| serde::de::Error::custom("missing string field"))
        };
        let size = o
            .get("size")
            .and_then(Value::as_u64)
            .ok_or_else(|| serde::de::Error::custom("missing size"))?;
        let cs_raw = o
            .get("chunk_size")
            .and_then(Value::as_u64)
            .ok_or_else(|| serde::de::Error::custom("missing chunk_size"))?;
        let chunk_size =
            u32::try_from(cs_raw).map_err(|_| serde::de::Error::custom("invalid chunk_size"))?;
        let url = match o.get("url") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return Err(serde::de::Error::custom("invalid url")),
        };
        Ok(Self {
            v: ver,
            cid: req_str("cid")?,
            key: req_str("key")?,
            size,
            merkle_root: req_str("merkle_root")?,
            chunk_size,
            url,
        })
    }
}

impl fmt::Debug for BlobDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobDescriptor")
            .field("v", &self.v)
            .field("cid", &self.cid)
            .field("key", &"<redacted>")
            .field("size", &self.size)
            .field("merkle_root", &self.merkle_root)
            .field("chunk_size", &self.chunk_size)
            .field("url", &self.url)
            .finish()
    }
}

impl BlobDescriptor {
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.v != 1 {
            return Err(CoreError::InvalidInput("descriptor version must be 1"));
        }
        cidv1_from_base32(&self.cid)?;
        BlobKey::from_b64url(&self.key)?;
        expected_chunk_count(self.size, self.chunk_size)?;
        let root_vec = URL_SAFE_NO_PAD
            .decode(&self.merkle_root)
            .map_err(|_| CoreError::InvalidInput("invalid descriptor merkle_root"))?;
        if root_vec.len() != 32 {
            return Err(CoreError::InvalidInput(
                "descriptor merkle_root must be 32 bytes",
            ));
        }
        if let Some(ref u) = self.url {
            if !validate_blob_url(u) {
                return Err(CoreError::InvalidInput("invalid descriptor url"));
            }
        }
        Ok(())
    }

    pub fn encode_json(&self) -> Result<Vec<u8>, CoreError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| CoreError::InvalidInput("descriptor encode failed"))
    }

    pub fn decode_json(bytes: &[u8], allow_url: bool) -> Result<Self, CoreError> {
        if bytes.len() > MAX_DESCRIPTOR_BYTES {
            return Err(CoreError::PayloadTooLarge);
        }
        let mut d: Self =
            serde_json::from_slice(bytes).map_err(|_| CoreError::InvalidInput("bad descriptor"))?;
        d.validate()?;
        if !allow_url {
            d.url = None;
        }
        Ok(d)
    }
}

/// Computes the canonical raw SHA-256 CIDv1 (multibase `b` base32lower) for
/// a `BlobManifest` built from the supplied fields.
pub fn canonical_manifest_cid(
    chunk_size: u32,
    total_size: u64,
    merkle_root_b64url: &str,
    chunk_cids: &[String],
) -> Result<String, CoreError> {
    let manifest = BlobManifest {
        v: 1,
        chunk_size,
        size: total_size,
        merkle_root: merkle_root_b64url.to_string(),
        chunks: chunk_cids.to_vec(),
    };
    let bytes = manifest.to_canonical_json()?;
    Ok(cidv1_to_base32(&cidv1_raw_from_bytes(&bytes)))
}

/// Validates an untrusted `BlobDescriptor` JSON payload and enforces `max_size`.
pub fn validate_blob_descriptor_json(
    bytes: &[u8],
    max_size: u64,
    allow_url: bool,
) -> Result<BlobDescriptor, CoreError> {
    let desc = BlobDescriptor::decode_json(bytes, allow_url)?;
    if desc.size > max_size {
        return Err(CoreError::PayloadTooLarge);
    }
    Ok(desc)
}

/// High-level helper: encrypts `plaintext` into chunks, builds its Merkle root,
/// packs the manifest + encrypted blocks into a verified CARv1 stream, and
/// returns `(BlobDescriptor, car_bytes)`.
pub fn pack_encrypted_blob_to_car(
    plaintext: &[u8],
    blob_key: &BlobKey,
    chunk_size: u32,
) -> Result<(BlobDescriptor, Vec<u8>), CoreError> {
    let total_size = plaintext.len() as u64;
    let count = expected_chunk_count(total_size, chunk_size)?;
    let mut enc_chunks = Vec::with_capacity(count);
    let mut chunk_cids = Vec::with_capacity(count);
    let mut blocks = Vec::with_capacity(count + 1);

    for i in 0..count {
        let is_last = i + 1 == count;
        let slice = if total_size == 0 {
            &[][..]
        } else {
            let start = i * chunk_size as usize;
            let end = (start + chunk_size as usize).min(plaintext.len());
            &plaintext[start..end]
        };
        let ct = encrypt_chunk(blob_key, chunk_size, total_size, i as u32, is_last, slice)?;
        let cid = cidv1_raw_from_bytes(&ct);
        chunk_cids.push(cidv1_to_base32(&cid));
        blocks.push(CarBlock {
            cid,
            data: ct.clone(),
        });
        enc_chunks.push(ct);
    }

    let root_hash = merkle_root(&enc_chunks);
    let root_b64 = URL_SAFE_NO_PAD.encode(root_hash);
    let manifest = BlobManifest {
        v: 1,
        chunk_size,
        size: total_size,
        merkle_root: root_b64.clone(),
        chunks: chunk_cids,
    };
    let manifest_bytes = manifest.to_canonical_json()?;
    let manifest_cid = cidv1_raw_from_bytes(&manifest_bytes);
    let manifest_cid_str = cidv1_to_base32(&manifest_cid);

    let mut all_blocks = Vec::with_capacity(blocks.len() + 1);
    all_blocks.push(CarBlock {
        cid: manifest_cid,
        data: manifest_bytes,
    });
    all_blocks.extend(blocks);

    let car_bytes = pack_car_v1(&[manifest_cid], &all_blocks)?;
    let desc = BlobDescriptor {
        v: 1,
        cid: manifest_cid_str,
        key: blob_key.to_b64url(),
        size: total_size,
        merkle_root: root_b64,
        chunk_size,
        url: None,
    };
    Ok((desc, car_bytes))
}

/// High-level helper: unpacks a CARv1 archive, verifies every CID, manifest,
/// and Merkle root, and decrypts all chunks back to the original plaintext.
pub fn unpack_and_decrypt_car(
    car_bytes: &[u8],
    desc: &BlobDescriptor,
    max_car_bytes: usize,
) -> Result<Vec<u8>, CoreError> {
    desc.validate()?;
    let blob_key = BlobKey::from_b64url(&desc.key)?;
    let expected_manifest_cid = cidv1_from_base32(&desc.cid)?;
    let expected_root: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&desc.merkle_root)
        .map_err(|_| CoreError::InvalidInput("bad merkle_root"))?
        .try_into()
        .map_err(|_| CoreError::InvalidInput("bad merkle_root length"))?;

    let archive = unpack_car_v1(car_bytes, max_car_bytes, MAX_BLOB_CHUNKS + 1, MAX_CAR_BLOCK_LEN)?;
    let mut block_index: HashMap<[u8; CIDV1_RAW_LEN], &[u8]> =
        HashMap::with_capacity(archive.blocks.len());
    for blk in &archive.blocks {
        block_index.entry(blk.cid).or_insert(blk.data.as_slice());
    }
    let manifest_data = block_index
        .get(&expected_manifest_cid)
        .copied()
        .ok_or(CoreError::InvalidInput("manifest block missing from car"))?;
    let manifest = BlobManifest::from_json(manifest_data)?;
    if manifest.size != desc.size
        || manifest.chunk_size != desc.chunk_size
        || manifest.merkle_root != desc.merkle_root
    {
        return Err(CoreError::CryptoFailure(
            "manifest does not match descriptor",
        ));
    }

    let mut enc_chunks: Vec<&[u8]> = Vec::with_capacity(manifest.chunks.len());
    for cid_str in &manifest.chunks {
        let cid = cidv1_from_base32(cid_str)?;
        let data = block_index
            .get(&cid)
            .copied()
            .ok_or(CoreError::InvalidInput("chunk block missing from car"))?;
        enc_chunks.push(data);
    }
    let actual_root = merkle_root_slices(&enc_chunks);
    if !bool::from(actual_root.ct_eq(&expected_root)) {
        return Err(CoreError::CryptoFailure("blob merkle root mismatch"));
    }

    let count = enc_chunks.len();
    let mut plaintext = Vec::with_capacity((desc.size as usize).min(car_bytes.len()));
    for (i, ct) in enc_chunks.iter().enumerate() {
        let is_last = i + 1 == count;
        let pt = decrypt_chunk(&blob_key, desc.chunk_size, desc.size, i as u32, is_last, ct)
            .ok_or(CoreError::CryptoFailure("blob chunk decrypt failed"))?;
        plaintext.extend_from_slice(&pt);
    }
    if plaintext.len() as u64 != desc.size {
        return Err(CoreError::CryptoFailure("blob plaintext size mismatch"));
    }
    Ok(plaintext)
}

/// Verifies that `plaintext` deterministically encrypts to the Merkle root and
/// canonical manifest CIDv1 named by `desc`, without allocating a CAR archive.
pub fn verify_blob_plaintext(desc: &BlobDescriptor, plaintext: &[u8]) -> bool {
    if plaintext.len() as u64 != desc.size || desc.validate().is_err() {
        return false;
    }
    let blob_key = match BlobKey::from_b64url(&desc.key) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let expected_cid = match cidv1_from_base32(&desc.cid) {
        Ok(c) => c,
        Err(_) => return false,
    };
    let expected_root: [u8; 32] = match URL_SAFE_NO_PAD
        .decode(&desc.merkle_root)
        .ok()
        .and_then(|v| v.try_into().ok())
    {
        Some(r) => r,
        None => return false,
    };
    let count = match expected_chunk_count(desc.size, desc.chunk_size) {
        Ok(c) => c,
        Err(_) => return false,
    };
    let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(count);
    let mut chunk_cids: Vec<String> = Vec::with_capacity(count);
    for i in 0..count {
        let is_last = i + 1 == count;
        let slice = if desc.size == 0 {
            &[][..]
        } else {
            let start = i * desc.chunk_size as usize;
            let end = (start + desc.chunk_size as usize).min(plaintext.len());
            &plaintext[start..end]
        };
        let ct = match encrypt_chunk(&blob_key, desc.chunk_size, desc.size, i as u32, is_last, slice)
        {
            Ok(c) => c,
            Err(_) => return false,
        };
        leaf_hashes.push(merkle_leaf_hash(&ct));
        chunk_cids.push(cidv1_to_base32(&cidv1_raw_from_bytes(&ct)));
    }
    let mut level = leaf_hashes;
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(merkle_node_hash(&level[i], &level[i + 1]));
            } else {
                next.push(level[i]);
            }
            i += 2;
        }
        level = next;
    }
    let actual_root = level[0];
    if !bool::from(actual_root.ct_eq(&expected_root)) {
        return false;
    }
    let manifest = BlobManifest {
        v: 1,
        chunk_size: desc.chunk_size,
        size: desc.size,
        merkle_root: desc.merkle_root.clone(),
        chunks: chunk_cids,
    };
    let manifest_bytes = match manifest.to_canonical_json() {
        Ok(b) => b,
        Err(_) => return false,
    };
    let actual_cid = cidv1_raw_from_bytes(&manifest_bytes);
    bool::from(actual_cid.ct_eq(&expected_cid))
}

// ---------------------------------------------------------------------------
// AP2F v1 live DataChannel file-transfer framing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ap2fKind {
    Offer = 0x01,
    RangeRequest = 0x02,
    Chunk = 0x03,
    Ack = 0x04,
    Complete = 0x05,
    Cancel = 0x06,
}

impl Ap2fKind {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::Offer),
            0x02 => Some(Self::RangeRequest),
            0x03 => Some(Self::Chunk),
            0x04 => Some(Self::Ack),
            0x05 => Some(Self::Complete),
            0x06 => Some(Self::Cancel),
            _ => None,
        }
    }
}

fn decode_peer_id_16(peer_id: &str) -> Result<[u8; 16], CoreError> {
    if !is_valid_peer_id(peer_id) {
        return Err(CoreError::InvalidPeerId);
    }
    let bytes = peer_id.as_bytes();
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi = (bytes[i * 2] as char).to_digit(16).ok_or(CoreError::InvalidPeerId)?;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16).ok_or(CoreError::InvalidPeerId)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ap2fFrame {
    pub kind: Ap2fKind,
    pub transfer_id: [u8; 16],
    pub index: u32,
    pub total: u32,
    pub target_peer: Option<String>,
    pub body: Vec<u8>,
}

pub fn encode_ap2f_frame(frame: &Ap2fFrame) -> Result<Vec<u8>, CoreError> {
    if frame.body.len() > MAX_CAR_BLOCK_LEN {
        return Err(CoreError::PayloadTooLarge);
    }
    let target_bytes = match frame.target_peer.as_deref() {
        Some(p) if !p.is_empty() => Some(decode_peer_id_16(p)?),
        _ => None,
    };
    let flags = if target_bytes.is_some() {
        AP2F_FLAG_HAS_TARGET_PEER
    } else {
        0
    };
    let extra = if target_bytes.is_some() { 16 } else { 0 };
    let mut out = Vec::with_capacity(AP2F_MIN_HEADER_LEN + extra + frame.body.len());
    out.extend_from_slice(&AP2F_MAGIC);
    out.push(AP2F_VERSION);
    out.push(frame.kind as u8);
    out.push(flags);
    out.extend_from_slice(&frame.transfer_id);
    out.extend_from_slice(&frame.index.to_be_bytes());
    out.extend_from_slice(&frame.total.to_be_bytes());
    if let Some(tb) = target_bytes {
        out.extend_from_slice(&tb);
    }
    out.extend_from_slice(&frame.body);
    Ok(out)
}

pub fn decode_ap2f_frame(bytes: &[u8]) -> Option<Ap2fFrame> {
    if bytes.len() < AP2F_MIN_HEADER_LEN || bytes[..4] != AP2F_MAGIC || bytes[4] != AP2F_VERSION {
        return None;
    }
    let kind = Ap2fKind::from_byte(bytes[5])?;
    let flags = bytes[6];
    if (flags & !AP2F_FLAG_HAS_TARGET_PEER) != 0 {
        return None;
    }
    let has_target = (flags & AP2F_FLAG_HAS_TARGET_PEER) != 0;
    let mut transfer_id = [0u8; 16];
    transfer_id.copy_from_slice(&bytes[7..23]);
    let index = u32::from_be_bytes(bytes[23..27].try_into().ok()?);
    let total = u32::from_be_bytes(bytes[27..31].try_into().ok()?);
    let mut offset = AP2F_MIN_HEADER_LEN;
    let target_peer = if has_target {
        if bytes.len() < offset + 16 {
            return None;
        }
        let pid = to_hex(&bytes[offset..offset + 16]);
        offset += 16;
        Some(pid)
    } else {
        None
    };
    if bytes.len() - offset > MAX_CAR_BLOCK_LEN {
        return None;
    }
    Some(Ap2fFrame {
        kind,
        transfer_id,
        index,
        total,
        target_peer,
        body: bytes[offset..].to_vec(),
    })
}

pub fn is_ap2f_frame(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4] == AP2F_MAGIC
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_empty_single_and_multi_chunk_car() {
        let key = BlobKey::from_parts([0x11; 32], [0x22; 8]);
        for size in [0usize, 1, 4096, 4097, 10_000] {
            let data: Vec<u8> = (0..size).map(|i| (i * 37 + 13) as u8).collect();
            let (desc, car) = pack_encrypted_blob_to_car(&data, &key, 4096).unwrap();
            assert!(desc.cid.starts_with("bafkrei"));
            let dec = unpack_and_decrypt_car(&car, &desc, MAX_CAR_BYTES).unwrap();
            assert_eq!(dec, data);

            // Tampering any byte of ciphertext or header must fail verification.
            let mut bad_car = car.clone();
            let last = bad_car.len() - 1;
            bad_car[last] ^= 0x01;
            assert!(unpack_and_decrypt_car(&bad_car, &desc, MAX_CAR_BYTES).is_err());
        }
    }

    #[test]
    fn cid_and_base32_canonical_validation() {
        let cid = cidv1_raw_from_bytes(b"hello world");
        let s = cidv1_to_base32(&cid);
        assert!(s.starts_with("bafkrei"));
        assert_eq!(cidv1_from_base32(&s).unwrap(), cid);
        assert!(cidv1_from_base32(&s.to_ascii_uppercase()).is_err());
        assert!(cidv1_from_base32(&format!("{s}=")).is_err());
        assert!(!cidv1_verify_bytes(&cid, b"hello worle"));
    }

    #[test]
    fn merkle_proof_roundtrip_and_odd_promotion() {
        let leaves: Vec<Vec<u8>> = (0..5u8).map(|i| vec![i; 16]).collect();
        let root = merkle_root(&leaves);
        for i in 0..leaves.len() {
            let proof = merkle_proof(&leaves, i).unwrap();
            assert!(verify_merkle_proof(&leaves[i], &proof, &root));
            let enc = encode_merkle_proof(&proof).unwrap();
            assert_eq!(decode_merkle_proof(&enc).unwrap(), proof);
            assert!(!verify_merkle_proof(b"tampered", &proof, &root));
        }
    }

    #[test]
    fn blob_url_and_descriptor_redaction() {
        assert!(validate_blob_url("https://app.example.org/pins/v1/car"));
        assert!(validate_blob_url("http://abcdef.onion/pins/v1/car"));
        assert!(validate_blob_url("http://127.0.0.1:8080/pins/v1/car"));
        assert!(!validate_blob_url("http://app.example.org/pins/v1/car"));
        assert!(!validate_blob_url("https://user:pass@app.example.org/pins"));
        assert!(!validate_blob_url("https://app.example.org/pins#frag"));
        assert!(!validate_blob_url("javascript:alert(1)"));

        let key = BlobKey::from_parts([0x5a; 32], [0x3c; 8]);
        assert_eq!(format!("{key:?}"), "BlobKey(<redacted>)");
        let (mut desc, _) = pack_encrypted_blob_to_car(b"abc", &key, 4096).unwrap();
        desc.url = Some("https://pins.example.org/pins/v1/car".into());
        assert!(!format!("{desc:?}").contains(&desc.key));
        let wire = desc.encode_json().unwrap();
        assert_eq!(BlobDescriptor::decode_json(&wire, false).unwrap().url, None);
        assert!(BlobDescriptor::decode_json(&wire, true).unwrap().url.is_some());
    }

    #[test]
    fn ap2f_frame_roundtrip() {
        let f = Ap2fFrame {
            kind: Ap2fKind::RangeRequest,
            transfer_id: [0xab; 16],
            index: 2,
            total: 9,
            target_peer: Some("0123456789abcdef0123456789abcdef".into()),
            body: vec![0, 0, 0, 2, 0, 0, 0, 5],
        };
        let wire = encode_ap2f_frame(&f).unwrap();
        assert!(is_ap2f_frame(&wire));
        assert_eq!(decode_ap2f_frame(&wire).unwrap(), f);
        assert!(decode_ap2f_frame(&wire[..10]).is_none());
        let mut bad_flags = wire.clone();
        bad_flags[6] = 0x02;
        assert!(decode_ap2f_frame(&bad_flags).is_none());

        let f2 = Ap2fFrame {
            target_peer: None,
            ..f.clone()
        };
        let wire2 = encode_ap2f_frame(&f2).unwrap();
        assert_eq!(decode_ap2f_frame(&wire2).unwrap(), f2);

        let key = BlobKey::from_parts([0x11; 32], [0x22; 8]);
        let (desc, _) = pack_encrypted_blob_to_car(b"verify plaintext", &key, 4096).unwrap();
        assert!(verify_blob_plaintext(&desc, b"verify plaintext"));
        assert!(!verify_blob_plaintext(&desc, b"verify plainteXt"));
    }

    #[test]
    fn car_structural_rejections_and_descriptor_helpers() {
        // Duplicate block CID rejected.
        let b1 = b"block-one".to_vec();
        let c1 = cidv1_raw_from_bytes(&b1);
        let dup_car = pack_car_v1(
            &[c1],
            &[
                CarBlock {
                    cid: c1,
                    data: b1.clone(),
                },
                CarBlock { cid: c1, data: b1 },
            ],
        )
        .unwrap();
        assert!(unpack_car_v1(&dup_car, MAX_CAR_BYTES, 16, MAX_CAR_BLOCK_LEN).is_err());

        // Empty block rejected.
        let ce = cidv1_raw_from_bytes(&[]);
        let empty_car = pack_car_v1(
            &[ce],
            &[CarBlock {
                cid: ce,
                data: Vec::new(),
            }],
        )
        .unwrap();
        assert!(unpack_car_v1(&empty_car, MAX_CAR_BYTES, 16, MAX_CAR_BLOCK_LEN).is_err());

        // Root missing from blocks rejected.
        let other = b"other-block".to_vec();
        let co = cidv1_raw_from_bytes(&other);
        let missing_root_car = pack_car_v1(&[c1], &[CarBlock { cid: co, data: other }]).unwrap();
        assert!(unpack_car_v1(&missing_root_car, MAX_CAR_BYTES, 16, MAX_CAR_BLOCK_LEN).is_err());

        // canonical_manifest_cid matches pack_encrypted_blob_to_car descriptor.cid.
        let key = BlobKey::from_parts([0x33; 32], [0x44; 8]);
        let pt = b"canonical manifest check";
        let (desc, _) = pack_encrypted_blob_to_car(pt, &key, 4096).unwrap();
        let ct0 = encrypt_chunk(&key, 4096, pt.len() as u64, 0, true, pt).unwrap();
        let cid0 = cidv1_to_base32(&cidv1_raw_from_bytes(&ct0));
        let recomputed =
            canonical_manifest_cid(4096, pt.len() as u64, &desc.merkle_root, &[cid0]).unwrap();
        assert_eq!(recomputed, desc.cid);

        // validate_blob_descriptor_json enforces max_size and rejects junk.
        let wire = desc.encode_json().unwrap();
        assert!(validate_blob_descriptor_json(&wire, pt.len() as u64, false).is_ok());
        assert!(validate_blob_descriptor_json(&wire, pt.len() as u64 - 1, false).is_err());
        assert!(validate_blob_descriptor_json(b"[]", 1024, false).is_err());
        assert!(validate_blob_descriptor_json(b"null", 1024, false).is_err());
    }
}
