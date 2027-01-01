use std::collections::HashMap;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const DC_SLICE_BYTES: usize = 8192;
pub const MAX_RELAY_SLICE_BYTES: usize = 32_768;
pub const MAX_CHUNK_COUNT: u32 = 4096;
const MIN_SLICE_ACCOUNTED_BYTES: usize = 64;

/// Computes the deterministic 8-byte content-hashed chunk ID:
/// `b64url(SHA-256(UTF8(enc) || u32be(n) || payload)[0..8])`.
pub fn chunk_id(enc: ChunkEncoding, n: u32, payload: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(enc.as_str().as_bytes());
    hasher.update(n.to_be_bytes());
    hasher.update(payload);
    let digest = hasher.finalize();
    URL_SAFE_NO_PAD.encode(&digest[..8])
}

pub fn dc_slice_size() -> usize {
    DC_SLICE_BYTES
}

pub fn relay_slice_size(max_frame_bytes: usize) -> usize {
    let usable = max_frame_bytes.saturating_sub(512);
    let est = (usable as f64 / 1.85).floor() as usize;
    est.clamp(256, MAX_RELAY_SLICE_BYTES)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkEncoding {
    Json,
    Bin,
}

impl ChunkEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Bin => "bin",
        }
    }
}

impl Serialize for ChunkEncoding {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ChunkEncoding {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "json" => Ok(Self::Json),
            "bin" => Ok(Self::Bin),
            _ => Err(serde::de::Error::custom("invalid chunk encoding")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkMessage {
    pub kind: String,
    pub id: String,
    pub i: u32,
    pub n: u32,
    pub enc: ChunkEncoding,
    pub d: String,
}

impl Serialize for ChunkMessage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("ChunkMessage", 6)?;
        s.serialize_field("kind", &self.kind)?;
        s.serialize_field("id", &self.id)?;
        s.serialize_field("i", &self.i)?;
        s.serialize_field("n", &self.n)?;
        s.serialize_field("enc", &self.enc)?;
        s.serialize_field("d", &self.d)?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for ChunkMessage {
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
        let req_u32 = |k: &str| {
            let n = o
                .get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| serde::de::Error::custom("missing integer field"))?;
            u32::try_from(n).map_err(|_| serde::de::Error::custom("integer out of range"))
        };
        let enc = match o.get("enc").and_then(Value::as_str) {
            Some("json") => ChunkEncoding::Json,
            Some("bin") => ChunkEncoding::Bin,
            _ => return Err(serde::de::Error::custom("invalid enc")),
        };
        Ok(Self {
            kind: req_str("kind")?,
            id: req_str("id")?,
            i: req_u32("i")?,
            n: req_u32("n")?,
            enc,
            d: req_str("d")?,
        })
    }
}

/// Splits `payload` into deterministic `chunk` messages of at most `slice_size` raw bytes.
pub fn split_into_chunks(
    enc: ChunkEncoding,
    payload: &[u8],
    slice_size: usize,
) -> Vec<ChunkMessage> {
    let step = slice_size.max(1);
    let total = payload.len().div_ceil(step).max(1);
    let n = u32::try_from(total).expect("chunk count exceeds u32::MAX");
    let id = chunk_id(enc, n, payload);

    if payload.is_empty() {
        return vec![ChunkMessage {
            kind: "chunk".to_string(),
            id,
            i: 0,
            n: 1,
            enc,
            d: String::new(),
        }];
    }

    payload
        .chunks(step)
        .enumerate()
        .map(|(i, slice)| ChunkMessage {
            kind: "chunk".to_string(),
            id: id.clone(),
            i: i as u32,
            n,
            enc,
            d: STANDARD.encode(slice),
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    InvalidChunk,
    Conflict,
    ByteLimitExceeded,
    ConcurrencyLimit,
    Expired,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChunkResult {
    Pending,
    DuplicateIgnored,
    Complete {
        id: String,
        enc: ChunkEncoding,
        payload: Vec<u8>,
    },
    Dropped {
        id: String,
        reason: DropReason,
    },
}

struct ActiveAssembly {
    enc: ChunkEncoding,
    n: u32,
    started_at_ms: u64,
    slices: HashMap<u32, Vec<u8>>,
    bytes: usize,
}

/// Per-peer bounded chunk reassembler.
pub struct ChunkReassembler {
    max_concurrent: usize,
    max_bytes: usize,
    max_age_ms: u64,
    active: HashMap<String, ActiveAssembly>,
    total_bytes: usize,
}

impl ChunkReassembler {
    pub fn new(max_concurrent: usize, max_bytes: usize, max_age_ms: u64) -> Self {
        Self {
            max_concurrent,
            max_bytes,
            max_age_ms,
            active: HashMap::new(),
            total_bytes: 0,
        }
    }

    pub fn expire(&mut self, now_ms: u64) -> Vec<(String, DropReason)> {
        let mut dropped = Vec::new();
        let expired: Vec<String> = self
            .active
            .iter()
            .filter(|(_, a)| now_ms.saturating_sub(a.started_at_ms) >= self.max_age_ms)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some(a) = self.active.remove(&id) {
                self.total_bytes = self.total_bytes.saturating_sub(a.bytes);
                dropped.push((id, DropReason::Expired));
            }
        }
        dropped
    }

    pub fn push(&mut self, now_ms: u64, msg: &ChunkMessage) -> ChunkResult {
        if msg.kind != "chunk" || msg.n == 0 || msg.n > MAX_CHUNK_COUNT || msg.i >= msg.n {
            return ChunkResult::Dropped {
                id: msg.id.clone(),
                reason: DropReason::InvalidChunk,
            };
        }
        let Ok(raw_id) = URL_SAFE_NO_PAD.decode(&msg.id) else {
            return ChunkResult::Dropped {
                id: msg.id.clone(),
                reason: DropReason::InvalidChunk,
            };
        };
        if raw_id.len() != 8 {
            return ChunkResult::Dropped {
                id: msg.id.clone(),
                reason: DropReason::InvalidChunk,
            };
        }
        let Ok(slice_bytes) = STANDARD.decode(&msg.d) else {
            return ChunkResult::Dropped {
                id: msg.id.clone(),
                reason: DropReason::InvalidChunk,
            };
        };
        if slice_bytes.is_empty() && msg.n > 1 {
            return ChunkResult::Dropped {
                id: msg.id.clone(),
                reason: DropReason::InvalidChunk,
            };
        }
        let accounted = slice_bytes.len().max(MIN_SLICE_ACCOUNTED_BYTES);

        if let Some(existing) = self.active.get(&msg.id) {
            if now_ms.saturating_sub(existing.started_at_ms) >= self.max_age_ms {
                if let Some(a) = self.active.remove(&msg.id) {
                    self.total_bytes = self.total_bytes.saturating_sub(a.bytes);
                }
                return ChunkResult::Dropped {
                    id: msg.id.clone(),
                    reason: DropReason::Expired,
                };
            }
            if existing.enc != msg.enc || existing.n != msg.n {
                if let Some(a) = self.active.remove(&msg.id) {
                    self.total_bytes = self.total_bytes.saturating_sub(a.bytes);
                }
                return ChunkResult::Dropped {
                    id: msg.id.clone(),
                    reason: DropReason::Conflict,
                };
            }
            if let Some(prev) = existing.slices.get(&msg.i) {
                if prev == &slice_bytes {
                    return ChunkResult::DuplicateIgnored;
                }
                if let Some(a) = self.active.remove(&msg.id) {
                    self.total_bytes = self.total_bytes.saturating_sub(a.bytes);
                }
                return ChunkResult::Dropped {
                    id: msg.id.clone(),
                    reason: DropReason::Conflict,
                };
            }
            if self.total_bytes.saturating_add(accounted) > self.max_bytes {
                if let Some(a) = self.active.remove(&msg.id) {
                    self.total_bytes = self.total_bytes.saturating_sub(a.bytes);
                }
                return ChunkResult::Dropped {
                    id: msg.id.clone(),
                    reason: DropReason::ByteLimitExceeded,
                };
            }
        } else {
            if self.active.len() >= self.max_concurrent {
                return ChunkResult::Dropped {
                    id: msg.id.clone(),
                    reason: DropReason::ConcurrencyLimit,
                };
            }
            if self.total_bytes.saturating_add(accounted) > self.max_bytes {
                return ChunkResult::Dropped {
                    id: msg.id.clone(),
                    reason: DropReason::ByteLimitExceeded,
                };
            }
            self.active.insert(
                msg.id.clone(),
                ActiveAssembly {
                    enc: msg.enc,
                    n: msg.n,
                    started_at_ms: now_ms,
                    slices: HashMap::new(),
                    bytes: 0,
                },
            );
        }

        let entry = self.active.get_mut(&msg.id).expect("assembly exists");
        self.total_bytes += accounted;
        entry.bytes += accounted;
        entry.slices.insert(msg.i, slice_bytes);

        if entry.slices.len() == entry.n as usize {
            let done = self.active.remove(&msg.id).expect("assembly exists");
            self.total_bytes = self.total_bytes.saturating_sub(done.bytes);
            let mut payload = Vec::with_capacity(done.bytes);
            for i in 0..done.n {
                payload.extend_from_slice(&done.slices[&i]);
            }
            if chunk_id(done.enc, done.n, &payload) != msg.id {
                return ChunkResult::Dropped {
                    id: msg.id.clone(),
                    reason: DropReason::InvalidChunk,
                };
            }
            ChunkResult::Complete {
                id: msg.id.clone(),
                enc: done.enc,
                payload,
            }
        } else {
            ChunkResult::Pending
        }
    }

    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    pub fn in_flight_bytes(&self) -> usize {
        self.total_bytes
    }
}
