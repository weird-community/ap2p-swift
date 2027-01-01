use std::collections::{HashMap, HashSet, VecDeque};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::{MailboxRotation, NamespaceConfig};
use crate::delegation::{verify_revocation_tombstone, RevocationTombstone};
use crate::derivations::{
    derive_mailbox_key, derive_mailbox_room_id, mailbox_bucket_for_write, mailbox_buckets_for_read,
    RoomSecret,
};
use crate::envelope::{open_mailbox_blob, seal_mailbox_blob};
use crate::error::CoreError;
use crate::json_guard::DEFAULT_MAX_JSON_DEPTH;
use crate::pq::EntropySource;

const MAX_SEEN_MAILBOX_HASHES: usize = 16_384;
const MAX_CURSOR_ENTRIES: usize = 16_384;

/// Transport-level 16-byte SHA-256 prefix used to deduplicate mailbox blobs.
pub fn mailbox_blob_dedup_id(blob: &[u8]) -> [u8; 16] {
    let digest = Sha256::digest(blob);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// A mailbox deposit request ready for the host HTTP adapter to `POST`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxDeposit {
    pub bucket: String,
    pub mailbox_room_id: String,
    pub blob: Vec<u8>,
}

/// A mailbox poll request for one active rotation bucket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxPollTarget {
    pub bucket: String,
    pub mailbox_room_id: String,
    /// Decimal string cursor for `after=` query parameter (`"0"` when empty).
    pub after_seq: String,
}

/// A decrypted mailbox entry preserving its rotation bucket and decimal sequence cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxPolledItem {
    pub bucket: String,
    pub seq: String,
    pub value: Value,
}

/// Sans-I/O mailbox engine supporting time-bucketed rotation, `0x02` universal-padded
/// blobs, 16-byte SHA-256 prefix deduplication, per-endpoint bucket cursors, and
/// arbitrary-precision decimal `seq` ordering.
pub struct MailboxEngine {
    cfg: NamespaceConfig,
    secret: RoomSecret,
    rotation: MailboxRotation,
    max_json_depth: usize,
    cursors: HashMap<(String, String), u128>,
    cursor_order: VecDeque<(String, String)>,
    seen_hashes: HashSet<[u8; 16]>,
    seen_order: VecDeque<[u8; 16]>,
}

impl MailboxEngine {
    pub fn new(cfg: NamespaceConfig, secret: RoomSecret, rotation: MailboxRotation) -> Self {
        Self {
            cfg,
            secret,
            rotation,
            max_json_depth: DEFAULT_MAX_JSON_DEPTH,
            cursors: HashMap::new(),
            cursor_order: VecDeque::new(),
            seen_hashes: HashSet::new(),
            seen_order: VecDeque::new(),
        }
    }

    fn set_cursor(&mut self, key: (String, String), value: u128) {
        if !self.cursors.contains_key(&key) {
            if self.cursor_order.len() >= MAX_CURSOR_ENTRIES {
                if let Some(old) = self.cursor_order.pop_front() {
                    self.cursors.remove(&old);
                }
            }
            self.cursor_order.push_back(key.clone());
        }
        self.cursors.insert(key, value);
    }

    pub fn with_max_json_depth(mut self, max_json_depth: usize) -> Self {
        self.max_json_depth = max_json_depth;
        self
    }

    pub fn build_deposit(
        &self,
        now_unix_s: u64,
        inner_json: &str,
        rng: &mut dyn EntropySource,
    ) -> Result<MailboxDeposit, CoreError> {
        let mut iv = [0u8; 12];
        rng.fill_bytes(&mut iv);
        self.build_deposit_with_iv(now_unix_s, inner_json, &iv)
    }

    pub fn build_deposit_with_iv(
        &self,
        now_unix_s: u64,
        inner_json: &str,
        random_iv: &[u8; 12],
    ) -> Result<MailboxDeposit, CoreError> {
        let bucket = mailbox_bucket_for_write(now_unix_s, self.rotation);
        let mailbox_room_id = derive_mailbox_room_id(&self.secret, &self.cfg, &bucket);
        let k_mbx = derive_mailbox_key(&self.secret, &self.cfg, &bucket);
        let blob = seal_mailbox_blob(&self.cfg, &mailbox_room_id, &k_mbx, random_iv, inner_json)?;
        Ok(MailboxDeposit {
            bucket,
            mailbox_room_id,
            blob,
        })
    }

    pub fn build_revocation_deposit(
        &self,
        now_unix_s: u64,
        tombstone: &RevocationTombstone,
        rng: &mut dyn EntropySource,
    ) -> Result<MailboxDeposit, CoreError> {
        let mut iv = [0u8; 12];
        rng.fill_bytes(&mut iv);
        self.build_revocation_deposit_with_iv(now_unix_s, tombstone, &iv)
    }

    pub fn build_revocation_deposit_with_iv(
        &self,
        now_unix_s: u64,
        tombstone: &RevocationTombstone,
        random_iv: &[u8; 12],
    ) -> Result<MailboxDeposit, CoreError> {
        if verify_revocation_tombstone(&self.cfg, tombstone).is_none() {
            return Err(CoreError::InvalidInput("invalid revocation tombstone"));
        }
        let inner = serde_json::json!({ "kind": "revoke", "tombstone": tombstone }).to_string();
        self.build_deposit_with_iv(now_unix_s, &inner, random_iv)
    }

    /// Returns poll targets for the default single-endpoint cursor namespace (`""`).
    pub fn poll_targets(&self, now_unix_s: u64) -> Vec<MailboxPollTarget> {
        self.poll_targets_for("", now_unix_s)
    }

    /// Returns poll targets with sequence cursors isolated to `endpoint_id`.
    pub fn poll_targets_for(&self, endpoint_id: &str, now_unix_s: u64) -> Vec<MailboxPollTarget> {
        mailbox_buckets_for_read(now_unix_s, self.rotation)
            .into_iter()
            .map(|bucket| {
                let mailbox_room_id = derive_mailbox_room_id(&self.secret, &self.cfg, &bucket);
                let after_seq = self
                    .cursors
                    .get(&(endpoint_id.to_string(), bucket.clone()))
                    .copied()
                    .unwrap_or(0)
                    .to_string();
                MailboxPollTarget {
                    bucket,
                    mailbox_room_id,
                    after_seq,
                }
            })
            .collect()
    }

    /// Statelessly decrypts a single `0x02` mailbox blob for `bucket` without mutating
    /// cursors or deduplication state (for paged `replay(after/before/limit)` reads).
    pub fn open_blob_in_bucket(&self, bucket: &str, blob: &[u8]) -> Option<Value> {
        let mailbox_room_id = derive_mailbox_room_id(&self.secret, &self.cfg, bucket);
        let k_mbx = derive_mailbox_key(&self.secret, &self.cfg, bucket);
        open_mailbox_blob(
            &self.cfg,
            &mailbox_room_id,
            &k_mbx,
            blob,
            self.max_json_depth,
        )
    }

    /// Monotonically advances the stored cursor for `(endpoint_id, bucket)` to `seq_decimal`.
    pub fn set_cursor_for(
        &mut self,
        endpoint_id: &str,
        bucket: &str,
        seq_decimal: &str,
    ) -> Result<(), CoreError> {
        let parsed = seq_decimal
            .parse::<u128>()
            .map_err(|_| CoreError::InvalidInput("invalid decimal mailbox seq cursor"))?;
        let key = (endpoint_id.to_string(), bucket.to_string());
        let prev = self.cursors.get(&key).copied().unwrap_or(0);
        if parsed > prev {
            self.set_cursor(key, parsed);
        }
        Ok(())
    }

    /// Exports all per-endpoint bucket cursors as versioned JSON for persistence across relaunches.
    pub fn export_cursors_json(&self) -> Result<String, CoreError> {
        let mut by_ep: std::collections::BTreeMap<&str, std::collections::BTreeMap<&str, String>> =
            std::collections::BTreeMap::new();
        for ((ep, bucket), seq) in &self.cursors {
            if *seq > 0 {
                by_ep
                    .entry(ep.as_str())
                    .or_default()
                    .insert(bucket.as_str(), seq.to_string());
            }
        }
        serde_json::to_string(&serde_json::json!({
            "v": 1,
            "cursors": by_ep,
        }))
        .map_err(|_| CoreError::CryptoFailure("failed to serialize mailbox cursors"))
    }

    /// Imports persisted per-endpoint bucket cursors monotonically (`max(existing, imported)`).
    pub fn import_cursors_json(&mut self, json_str: &str) -> Result<(), CoreError> {
        let v: Value = serde_json::from_str(json_str)
            .map_err(|_| CoreError::InvalidInput("invalid mailbox cursors json"))?;
        let obj = v
            .as_object()
            .ok_or(CoreError::InvalidInput("cursors json must be an object"))?;
        let ver = obj
            .get("v")
            .and_then(Value::as_u64)
            .ok_or(CoreError::InvalidInput("missing cursors version"))?;
        if ver != 1 {
            return Err(CoreError::InvalidInput("unsupported cursors version"));
        }
        let map = obj
            .get("cursors")
            .and_then(Value::as_object)
            .ok_or(CoreError::InvalidInput("missing cursors map"))?;
        for (ep, buckets_val) in map {
            let buckets = buckets_val
                .as_object()
                .ok_or(CoreError::InvalidInput("invalid endpoint cursor map"))?;
            for (bucket, seq_val) in buckets {
                let seq_str = seq_val
                    .as_str()
                    .ok_or(CoreError::InvalidInput("cursor seq must be a string"))?;
                self.set_cursor_for(ep, bucket, seq_str)?;
            }
        }
        Ok(())
    }

    /// Processes polled items using the default single-endpoint cursor namespace (`""`).
    pub fn ingest_polled(
        &mut self,
        bucket: &str,
        oldest_seq: Option<&str>,
        items: &[(&str, &[u8])],
    ) -> Vec<Value> {
        self.ingest_polled_for("", bucket, oldest_seq, items)
    }

    /// Processes polled `(seq_decimal_str, raw_blob)` items for `(endpoint_id, bucket)`,
    /// decrypting unseen valid `0x02` blobs, deduplicating across all endpoints after AEAD
    /// verification, and advancing only this endpoint's bucket cursor monotonically.
    pub fn ingest_polled_for(
        &mut self,
        endpoint_id: &str,
        bucket: &str,
        oldest_seq: Option<&str>,
        items: &[(&str, &[u8])],
    ) -> Vec<Value> {
        self.ingest_polled_items_for(endpoint_id, bucket, oldest_seq, items)
            .into_iter()
            .map(|it| it.value)
            .collect()
    }

    /// Same as `ingest_polled_for`, returning `(bucket, seq, value)` for each decrypted item.
    pub fn ingest_polled_items_for(
        &mut self,
        endpoint_id: &str,
        bucket: &str,
        oldest_seq: Option<&str>,
        items: &[(&str, &[u8])],
    ) -> Vec<MailboxPolledItem> {
        let mailbox_room_id = derive_mailbox_room_id(&self.secret, &self.cfg, bucket);
        let k_mbx = derive_mailbox_key(&self.secret, &self.cfg, bucket);
        let key = (endpoint_id.to_string(), bucket.to_string());
        if let Some("0") = oldest_seq {
            if items.is_empty() {
                // Confirmed empty room / server reset on this endpoint: reset cursor to 0.
                self.set_cursor(key.clone(), 0);
            }
        } else if let Some(oldest_str) = oldest_seq {
            if let Ok(oldest) = oldest_str.parse::<u128>() {
                if let Some(&prev) = self.cursors.get(&key) {
                    if prev < oldest {
                        self.set_cursor(key.clone(), 0);
                    }
                }
            }
        }

        let mut out = Vec::new();
        let mut cursor = self.cursors.get(&key).copied().unwrap_or(0);
        for (seq_str, blob) in items {
            // Advance cursor past every valid numeric seq so undecryptable blobs cannot stall reads.
            if let Ok(seq) = seq_str.parse::<u128>() {
                if seq > cursor {
                    cursor = seq;
                }
            }
            let dedup_id = mailbox_blob_dedup_id(blob);
            if self.seen_hashes.contains(&dedup_id) {
                continue;
            }
            if let Some(val) = open_mailbox_blob(
                &self.cfg,
                &mailbox_room_id,
                &k_mbx,
                blob,
                self.max_json_depth,
            ) {
                if self.seen_hashes.insert(dedup_id) {
                    if self.seen_order.len() >= MAX_SEEN_MAILBOX_HASHES {
                        if let Some(old) = self.seen_order.pop_front() {
                            self.seen_hashes.remove(&old);
                        }
                    }
                    self.seen_order.push_back(dedup_id);
                }
                out.push(MailboxPolledItem {
                    bucket: bucket.to_string(),
                    seq: (*seq_str).to_string(),
                    value: val,
                });
            }
        }
        self.set_cursor(key, cursor);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn per_endpoint_cursors_handle_skewed_clocks_and_dedup_shared_blobs() {
        let cfg = NamespaceConfig::new("example/multihome").unwrap();
        let secret = RoomSecret::from_bytes([0x11u8; 32].to_vec()).unwrap();
        let mut engine = MailboxEngine::new(cfg, secret, MailboxRotation::Static);
        let now_s = 1_750_000_000u64;

        let dep_shared = engine
            .build_deposit_with_iv(now_s, &json!({"kind": "msg", "payload": "shared"}).to_string(), &[1u8; 12])
            .unwrap();
        let dep_b_only = engine
            .build_deposit_with_iv(now_s, &json!({"kind": "msg", "payload": "b-only"}).to_string(), &[2u8; 12])
            .unwrap();

        // Operator A has a much higher sequence clock than operator B.
        let from_a = engine.ingest_polled_for(
            "op-a",
            &dep_shared.bucket,
            Some("9000000"),
            &[("9000000", &dep_shared.blob)],
        );
        assert_eq!(from_a.len(), 1);
        assert_eq!(from_a[0]["payload"], "shared");

        // 100 undecryptable blobs must advance the cursor so message 101 is still reachable.
        let junk_blob = [0x02u8, 0x01, 0x00, 0x00, 0x00];
        let mut junk_items: Vec<(String, &[u8])> = Vec::new();
        for seq in 9_000_001..=9_000_100u64 {
            junk_items.push((seq.to_string(), &junk_blob));
        }
        let junk_refs: Vec<(&str, &[u8])> = junk_items
            .iter()
            .map(|(s, b)| (s.as_str(), *b))
            .collect();
        let none = engine.ingest_polled_for("op-a", &dep_shared.bucket, Some("9000000"), &junk_refs);
        assert!(none.is_empty());
        let targets_a_after_junk = engine.poll_targets_for("op-a", now_s);
        assert_eq!(targets_a_after_junk[0].after_seq, "9000100");

        // Operator B cursor is still 0 (not polluted by op-a's 9000000).
        let targets_a = engine.poll_targets_for("op-a", now_s);
        let targets_b = engine.poll_targets_for("op-b", now_s);
        assert_eq!(targets_a[0].after_seq, "9000100");
        assert_eq!(targets_b[0].after_seq, "0");

        // Operator B returns both the duplicate shared blob (seq 10) and a unique blob (seq 12).
        let from_b = engine.ingest_polled_for(
            "op-b",
            &dep_shared.bucket,
            Some("10"),
            &[("10", &dep_shared.blob), ("12", &dep_b_only.blob)],
        );
        assert_eq!(from_b.len(), 1);
        assert_eq!(from_b[0]["payload"], "b-only");
        assert_eq!(engine.poll_targets_for("op-b", now_s)[0].after_seq, "12");
        assert_eq!(engine.poll_targets_for("op-a", now_s)[0].after_seq, "9000100");
    }

    #[test]
    fn forged_blob_does_not_poison_dedup_cache() {
        let cfg = NamespaceConfig::new("example/dedup").unwrap();
        let secret = RoomSecret::from_bytes([0x22u8; 32].to_vec()).unwrap();
        let mut engine = MailboxEngine::new(cfg, secret, MailboxRotation::Static);
        let now_s = 1_750_000_000u64;

        let dep = engine
            .build_deposit_with_iv(now_s, &json!({"kind": "msg", "payload": "ok"}).to_string(), &[3u8; 12])
            .unwrap();
        let mut corrupted = dep.blob.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x01;

        assert!(engine
            .ingest_polled_for("op-evil", &dep.bucket, Some("1"), &[("1", &corrupted)])
            .is_empty());
        // Authentic blob from honest operator must still decrypt and emit.
        let valid = engine.ingest_polled_for("op-good", &dep.bucket, Some("1"), &[("1", &dep.blob)]);
        assert_eq!(valid.len(), 1);
        assert_eq!(valid[0]["payload"], "ok");
    }
}
