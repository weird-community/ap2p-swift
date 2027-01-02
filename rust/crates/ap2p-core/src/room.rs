use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Value};

use crate::chunking::{
    dc_slice_size, relay_slice_size, split_into_chunks, ChunkEncoding, ChunkMessage,
    ChunkReassembler, ChunkResult, DropReason,
};
use crate::config::{
    CoverSchedule, CoverTrafficConfig, IpPrivacy, NamespaceConfig, RoomLimits, CHAFF_BUCKETS,
    MAX_COVER_INTERVAL_MS, MAX_DC_CHAFF_BUCKET, MIN_COVER_INTERVAL_MS,
};
use crate::derivations::{
    derive_pubsub_topic, derive_room_id, derive_sig_key, is_valid_peer_id, RoomSecret,
};
use crate::envelope::{open_control, seal_control, JsonEnvelope, PREFIX_BINARY_DIRECT};
use crate::error::CoreError;
use crate::identity::{
    delegation_cert_hash, verify_delegation_cert, verify_dskey_identity_sig,
    verify_identity_assertion_at, verify_revocation_tombstone, verify_skey_identity_sig,
    Fingerprint, HybridIdentity, IdentityAssertion, PeerDelegationInfo, PeerPublicKeys,
    RevocationStore, RevocationTombstone, CAP_ROOM,
};
use crate::ip_privacy::{allows_direct_in_mesh, sanitize_and_validate_sdp, scrub_ice_candidate};
use crate::json_guard::check_json_depth;
use crate::media::{
    compute_group_safety_number, compute_peer_safety_number, derive_media_epoch_key,
    member_media_commitment, MediaEpochKey, MemberIdentityBind, MAX_ACTIVE_STREAM_SLOTS,
    MAX_UNENCRYPTED_PREFIX_BYTES,
};
use crate::pq::{EntropySource, ED25519_PUB_LEN, MLDSA65_PUB_LEN, XWING_PUB_LEN};
use crate::replay::{ReplayWindow, Sealer};
use crate::sender_key::{
    unwrap_direct_skey, unwrap_skey, EphemeralRoomKem, InboundSenderKey, OutboundSenderKey,
    SkeyMessage, MAX_BINARY_DC_PAYLOAD,
};

const RESTART_LADDER_MS: [u64; 3] = [2_000, 5_000, 8_000];
const MAX_PENDING_INBOUND_FRAMES: usize = 64;
const MAX_NEW_PEERS_PER_ROSTER_UPDATE: usize = 64;
const MAX_PENDING_OUTBOUND: usize = 64;
const MAX_DEPARTED_PEERS: usize = 4096;
const MAX_VERIFIED_PEERS: usize = 256;
const MAX_OVERFLOW_REVOCATIONS: usize = 256;
const MAX_MEDIA_SIGNAL_BYTES: usize = 65_536;

fn sanitize_media_signal_payload(payload: &Value, allow_direct: bool) -> Option<Value> {
    let obj = payload.as_object()?;
    if serde_json::to_string(payload).ok()?.len() > MAX_MEDIA_SIGNAL_BYTES {
        return None;
    }
    let kind = obj.get("kind")?.as_str()?;
    match kind {
        "offer" | "answer" => {
            let sdp = obj.get("sdp")?.as_str()?;
            let clean_sdp = sanitize_and_validate_sdp(sdp, allow_direct)?;
            let mut clean_tracks = Vec::new();
            if let Some(tv) = obj.get("tracks") {
                let arr = tv.as_array()?;
                if arr.len() > MAX_ACTIVE_STREAM_SLOTS {
                    return None;
                }
                for item in arr {
                    let to = item.as_object()?;
                    let slot_raw = to.get("slot")?.as_u64()?;
                    let slot = u8::try_from(slot_raw).ok()?;
                    let prefix_raw = to.get("prefix")?.as_u64()?;
                    let prefix = usize::try_from(prefix_raw).ok()?;
                    if prefix > MAX_UNENCRYPTED_PREFIX_BYTES {
                        return None;
                    }
                    let mid = match to.get("mid") {
                        None | Some(Value::Null) => None,
                        Some(Value::String(m)) if m.len() <= 64 => Some(m.clone()),
                        _ => return None,
                    };
                    if let Some(mid_str) = mid {
                        clean_tracks.push(json!({ "slot": slot, "prefix": prefix, "mid": mid_str }));
                    } else {
                        clean_tracks.push(json!({ "slot": slot, "prefix": prefix }));
                    }
                }
            }
            Some(json!({
                "kind": kind,
                "sdp": clean_sdp,
                "tracks": clean_tracks,
            }))
        }
        "ice" => {
            let cand = match obj.get("candidate") {
                None | Some(Value::Null) => Value::Null,
                Some(Value::String(c)) => Value::String(scrub_ice_candidate(c, allow_direct)?),
                _ => return None,
            };
            let sdp_mid = match obj.get("sdpMid") {
                None | Some(Value::Null) => Value::Null,
                Some(Value::String(m)) if m.len() <= 64 => Value::String(m.clone()),
                _ => return None,
            };
            let sdp_mline_index = match obj.get("sdpMLineIndex") {
                None | Some(Value::Null) => Value::Null,
                Some(v) => {
                    let idx = v.as_u64()?;
                    if idx > 64 {
                        return None;
                    }
                    Value::from(idx)
                }
            };
            Some(json!({
                "kind": "ice",
                "candidate": cand,
                "sdpMid": sdp_mid,
                "sdpMLineIndex": sdp_mline_index,
            }))
        }
        _ => None,
    }
}

#[derive(Clone, PartialEq, Eq)]
struct OverflowRevocation {
    root_hex: String,
    revoked_device_hex: Option<String>,
    revoked_serial: Option<u64>,
    min_valid_serial: u64,
}

enum PendingInboundData {
    Json { env: JsonEnvelope, from_dc: bool },
    Binary(Vec<u8>),
}

/// Inputs fed into the sans-I/O `RoomEngine`.
#[derive(Clone, Debug)]
pub enum RoomInput {
    RosterUpdate {
        peers: Vec<String>,
    },
    WsSignal {
        from: String,
        payload: String,
    },
    DcText {
        from: String,
        text: String,
    },
    DcBinary {
        from: String,
        data: Vec<u8>,
    },
    DcOpen {
        peer_id: String,
    },
    DcClosed {
        peer_id: String,
    },
    PubsubFrame {
        from: String,
        payload: String,
    },
    LocalOffer {
        peer_id: String,
        sdp: String,
    },
    LocalAnswer {
        peer_id: String,
        sdp: String,
    },
    LocalIceCandidate {
        peer_id: String,
        candidate: Option<String>,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u32>,
    },
    SendJson {
        payload: Value,
    },
    SendBinary {
        data: Vec<u8>,
    },
    SetPeerDirectTrust {
        peer_id: String,
        trusted: bool,
    },
    SetHasTurnServers {
        available: bool,
    },
    SendRevocation {
        tombstone: RevocationTombstone,
    },
    IngestRevocation {
        tombstone: RevocationTombstone,
    },
    PinRoot {
        root_fingerprint_hex: String,
    },
    ImportRevocations {
        store_json: String,
    },
    EnableMedia {
        enabled: bool,
    },
    SendMediaSignal {
        to: String,
        payload: Value,
    },
    TimerTick,
}

/// Media WebRTC transport policy computed strictly from room `IpPrivacy` and peer trust.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediaRtcPolicy {
    pub allowed: bool,
    pub relay_only: bool,
}

/// Commands emitted by the sans-I/O `RoomEngine` for host adapters to execute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoomCommand {
    SendWsSignal {
        to: String,
        payload: String,
    },
    SendDcText {
        to: String,
        text: String,
    },
    SendDcBinary {
        to: String,
        data: Vec<u8>,
    },
    SendPubsub {
        topic: String,
        payload: String,
    },
    CreatePeerConnection {
        peer_id: String,
        channel_label: String,
        relay_only: bool,
        ice_restart: bool,
    },
    CreateOffer {
        peer_id: String,
    },
    CreateAnswer {
        peer_id: String,
        remote_sdp: String,
    },
    SetRemoteAnswer {
        peer_id: String,
        remote_sdp: String,
    },
    AddIceCandidate {
        peer_id: String,
        candidate: Option<String>,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u32>,
    },
    ClosePeerConnection {
        peer_id: String,
    },
    EmitPeerVerified {
        peer_id: String,
        identity: Option<Fingerprint>,
        delegation: Option<PeerDelegationInfo>,
    },
    EmitIdentityRevoked {
        root: Fingerprint,
        tombstone: RevocationTombstone,
    },
    EmitSelfDelegationInvalid {
        reason: String,
    },
    EmitPeerLeft {
        peer_id: String,
    },
    EmitMessage {
        from: String,
        payload: Value,
    },
    EmitBinary {
        from: String,
        data: Vec<u8>,
    },
    EmitAssemblyDropped {
        from: String,
        id: String,
        reason: DropReason,
    },
    EmitDirectPolicyChanged {
        peer_id: String,
        allow_direct: bool,
    },
    EmitMediaEpochChanged {
        peer_id: String,
        epoch: String,
        gen: u64,
        purge_prior: bool,
    },
    EmitMediaSignal {
        from: String,
        payload: Value,
    },
}

struct DepartedPeerFloor {
    control_replay: ReplayWindow,
    last_skey_gen: u64,
    retired_skey_epochs: VecDeque<[u8; 4]>,
    last_dskey_gen: u64,
    retired_dskey_epochs: VecDeque<[u8; 4]>,
    prior_identity: Option<Fingerprint>,
}

struct PeerState {
    first_seen_ms: u64,
    verified: bool,
    rk: Option<[u8; XWING_PUB_LEN]>,
    identity: Option<Fingerprint>,
    expected_identity: Option<Fingerprint>,
    delegation: Option<PeerDelegationInfo>,
    delegation_cert_hash: Option<[u8; 32]>,
    identity_keys: Option<([u8; ED25519_PUB_LEN], [u8; MLDSA65_PUB_LEN])>,
    peer_public_keys: Option<PeerPublicKeys>,
    control_replay: ReplayWindow,
    inbound_skey: Option<InboundSenderKey>,
    min_skey_gen: u64,
    retired_skey_epochs: VecDeque<[u8; 4]>,
    outbound_dskey: Option<OutboundSenderKey>,
    dskey_sent_epoch: Option<[u8; 4]>,
    inbound_dskey: Option<InboundSenderKey>,
    min_dskey_gen: u64,
    retired_dskey_epochs: VecDeque<[u8; 4]>,
    pending_inbound: VecDeque<PendingInboundData>,
    pending_inbound_bytes: usize,
    pending_direct_inbound: VecDeque<PendingInboundData>,
    pending_direct_inbound_bytes: usize,
    skey_sent_epoch: Option<[u8; 4]>,
    pending_media_purge: bool,
    reassembler: ChunkReassembler,
    direct_reassembler: ChunkReassembler,
    dc_open: bool,
    dc_created_relay_only: Option<bool>,
    pc_answered_offer: bool,
    trusted_direct: bool,
    direct_trust_resolved: bool,
    rtc_neg_id: u64,
    dropped_offer_neg_id: u64,
    dc_negotiation_started_ms: Option<u64>,
    restart_attempt: usize,
    next_retry_at_ms: Option<u64>,
    last_restart_ask_ms: Option<u64>,
    last_fast_restart_ms: Option<u64>,
}

enum QueuedOutbound {
    Json { json: String, target: Option<String> },
    Binary { data: Vec<u8>, target: Option<String> },
}

struct PrechunkedItem {
    id: String,
    json: String,
    targets: Vec<String>,
    direct_to: Option<String>,
}

/// Sans-I/O room engine enforcing white-label E2E v1, PQ Sender Keys, `IpPrivacy`,
/// outbound/inbound SDP & ICE firewall, chunking, and XOR-distance mesh caps.
pub struct RoomEngine {
    cfg: NamespaceConfig,
    secret: RoomSecret,
    room_id: String,
    pubsub_topic: String,
    self_peer_id: String,
    identity: Option<HybridIdentity>,
    self_assertion: Option<IdentityAssertion>,
    self_delegation_revoked: bool,
    self_delegation_invalid_emitted: bool,
    revocations: RevocationStore,
    overflow_revocations: VecDeque<OverflowRevocation>,
    ip_privacy: IpPrivacy,
    has_turn_servers: bool,
    limits: RoomLimits,
    ephemeral_kem: EphemeralRoomKem,
    control_sealer: Sealer,
    next_skey_gen: u64,
    next_dskey_gen: u64,
    outbound_skey: OutboundSenderKey,
    peers: BTreeMap<String, PeerState>,
    departed_peers: BTreeMap<String, DepartedPeerFloor>,
    departed_order: VecDeque<String>,
    unverified_order: VecDeque<String>,
    pending_eviction_cmds: Vec<RoomCommand>,
    pending_outbound: VecDeque<QueuedOutbound>,
    pending_shaped_outbound: VecDeque<QueuedOutbound>,
    pending_shaped_bytes: usize,
    pending_shaped_chunks: VecDeque<PrechunkedItem>,
    next_chaff_at_ms: Option<u64>,
    chaff_not_before_ms: u64,
    media_enabled: bool,
    media_key_exported: bool,
}

impl fmt::Debug for RoomEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomEngine")
            .field("namespace", &self.cfg.namespace())
            .field("self_peer_id", &self.self_peer_id)
            .field("ip_privacy", &self.ip_privacy)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl RoomEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg: NamespaceConfig,
        secret: RoomSecret,
        self_peer_id: String,
        identity: Option<HybridIdentity>,
        ip_privacy: IpPrivacy,
        has_turn_servers: bool,
        limits: RoomLimits,
        now_ms: u64,
        rng: &mut dyn EntropySource,
    ) -> Result<Self, CoreError> {
        if !is_valid_peer_id(&self_peer_id) {
            return Err(CoreError::InvalidPeerId);
        }
        let room_id = derive_room_id(&secret, &cfg);
        let pubsub_topic = derive_pubsub_topic(&secret, &cfg);
        let ephemeral_kem = EphemeralRoomKem::generate(rng);
        let now_unix_s = now_ms / 1000;
        let self_assertion = match identity.as_ref() {
            Some(id) => {
                if let Some(cert) = id.delegation() {
                    if verify_delegation_cert(&cfg, cert, CAP_ROOM, Some(now_unix_s), None)
                        .is_none()
                    {
                        return Err(CoreError::InvalidInput(
                            "invalid or expired room delegation certificate",
                        ));
                    }
                }
                Some(id.assert_for_room(
                    &cfg,
                    &room_id,
                    &self_peer_id,
                    ephemeral_kem.public_bytes(),
                    rng,
                )?)
            }
            None => None,
        };
        let control_sealer = Sealer::from_rng(rng);
        let limits = limits.sanitized();
        let next_chaff_at_ms = if limits.cover_traffic.enabled {
            Some(now_ms.saturating_add(sample_chaff_delay(&limits.cover_traffic, rng)))
        } else {
            None
        };
        let mut revocations = RevocationStore::new();
        if let Some(ref id) = identity {
            let _ = revocations.set_local_root(&id.effective_fingerprint().hex);
        }
        Ok(Self {
            cfg,
            secret,
            room_id,
            pubsub_topic,
            self_peer_id,
            identity,
            self_assertion,
            self_delegation_revoked: false,
            self_delegation_invalid_emitted: false,
            revocations,
            overflow_revocations: VecDeque::new(),
            ip_privacy,
            has_turn_servers,
            limits,
            ephemeral_kem,
            control_sealer,
            next_skey_gen: 1,
            next_dskey_gen: 0,
            outbound_skey: OutboundSenderKey::generate_with_gen(1, now_ms, rng),
            peers: BTreeMap::new(),
            departed_peers: BTreeMap::new(),
            departed_order: VecDeque::new(),
            unverified_order: VecDeque::new(),
            pending_eviction_cmds: Vec::new(),
            pending_outbound: VecDeque::new(),
            pending_shaped_outbound: VecDeque::new(),
            pending_shaped_bytes: 0,
            pending_shaped_chunks: VecDeque::new(),
            next_chaff_at_ms,
            chaff_not_before_ms: 0,
            media_enabled: false,
            media_key_exported: false,
        })
    }

    /// Recommended host `TimerTick` cadence in milliseconds.
    pub fn recommended_tick_ms(&self) -> u64 {
        if !self.limits.cover_traffic.enabled {
            500
        } else {
            (self.limits.cover_traffic.interval_ms / 10).clamp(50, 1_000)
        }
    }

    pub fn room_id(&self) -> &str {
        &self.room_id
    }

    pub fn pubsub_topic(&self) -> &str {
        &self.pubsub_topic
    }

    pub fn self_peer_id(&self) -> &str {
        &self.self_peer_id
    }

    pub fn verified_peers(&self) -> Vec<String> {
        self.peers
            .iter()
            .filter(|(_, p)| p.verified)
            .map(|(id, _)| id.clone())
            .collect()
    }

    pub fn current_skey_epoch(&self) -> [u8; 4] {
        self.outbound_skey.epoch()
    }

    pub fn peer_delegation(&self, peer_id: &str) -> Option<&PeerDelegationInfo> {
        self.peers.get(peer_id).and_then(|p| p.delegation.as_ref())
    }

    pub fn peer_public_keys(&self, peer_id: &str) -> Option<&PeerPublicKeys> {
        self.peers
            .get(peer_id)
            .filter(|p| p.verified)
            .and_then(|p| p.peer_public_keys.as_ref())
    }

    /// Returns the active transport for a verified peer: `"direct_rtc"`, `"relayed_rtc"`,
    /// or `"signaling"`; `None` when the peer is not verified in the room.
    pub fn peer_transport(&self, peer_id: &str) -> Option<&'static str> {
        let peer = self.peers.get(peer_id)?;
        if !peer.verified {
            return None;
        }
        if peer.dc_open {
            if peer.dc_created_relay_only == Some(false) {
                Some("direct_rtc")
            } else {
                Some("relayed_rtc")
            }
        } else {
            Some("signaling")
        }
    }

    pub fn revocations_json(&self) -> String {
        self.revocations
            .to_json()
            .unwrap_or_else(|_| r#"{"v":1,"pinned_roots":[],"tombstones":[]}"#.to_string())
    }

    /// Returns whether the local identity's delegation certificate (if any) is
    /// currently unrevoked and within its validity window at `now_ms`.
    pub fn self_delegation_usable(&self, now_ms: u64) -> bool {
        if self.self_delegation_revoked {
            return false;
        }
        let Some(cert) = self.identity.as_ref().and_then(|id| id.delegation()) else {
            return true;
        };
        let now_s = now_ms / 1000;
        now_s < cert.expires_at && !self.revocations.is_cert_revoked(&self.cfg, cert)
    }

    fn clear_outbound_queues(&mut self) {
        self.pending_outbound.clear();
        self.pending_shaped_outbound.clear();
        self.pending_shaped_chunks.clear();
        self.pending_shaped_bytes = 0;
    }

    fn check_self_delegation(&mut self, now_ms: u64, cmds: &mut Vec<RoomCommand>) -> bool {
        if let Some(cert) = self.identity.as_ref().and_then(|id| id.delegation()) {
            if self.revocations.is_cert_revoked(&self.cfg, cert) {
                self.self_delegation_revoked = true;
            }
        }
        if self.self_delegation_usable(now_ms) {
            self.self_delegation_invalid_emitted = false;
            return true;
        }
        self.clear_outbound_queues();
        if !self.self_delegation_invalid_emitted {
            self.self_delegation_invalid_emitted = true;
            let reason = if self.self_delegation_revoked {
                "revoked"
            } else {
                "expired"
            };
            cmds.push(RoomCommand::EmitSelfDelegationInvalid {
                reason: reason.to_string(),
            });
        }
        false
    }

    pub fn revocations(&self) -> &RevocationStore {
        &self.revocations
    }

    pub fn pin_root(&mut self, root_fp_hex: &str) -> Result<(), CoreError> {
        self.revocations.pin_root(root_fp_hex)
    }

    pub fn export_revocations_into(&self, dst: &mut RevocationStore) -> Result<(), CoreError> {
        dst.merge_from(&self.revocations)
    }

    fn active_peer_roots(&self) -> BTreeSet<String> {
        let mut active = BTreeSet::new();
        if let Some(ref id) = self.identity {
            active.insert(id.effective_fingerprint().hex);
        }
        for p in self.peers.values() {
            if p.verified {
                if let Some(ref fp) = p.identity {
                    active.insert(fp.hex.clone());
                }
            }
        }
        active
    }

    /// Merges revocation state from an external validated store without re-verifying signatures.
    pub fn sync_from_revocations(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        store: &RevocationStore,
    ) -> Result<Vec<RoomCommand>, CoreError> {
        let active = self.active_peer_roots();
        self.revocations.merge_from_protecting(store, &active)?;
        let mut cmds = Vec::new();
        if let Some(cert) = self.identity.as_ref().and_then(|id| id.delegation()) {
            if store.is_cert_revoked(&self.cfg, cert) {
                self.self_delegation_revoked = true;
            }
        }
        let _ = self.check_self_delegation(now_ms, &mut cmds);
        let skipped_bad: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, p)| {
                p.delegation
                    .as_ref()
                    .is_some_and(|d| store.is_delegation_revoked(d))
            })
            .map(|(id, _)| id.clone())
            .collect();
        let mut verified_evicted = false;
        for id in skipped_bad {
            if let Some(p) = self.peers.remove(&id) {
                if p.dc_created_relay_only.is_some() || p.dc_open {
                    cmds.push(RoomCommand::ClosePeerConnection {
                        peer_id: id.clone(),
                    });
                }
                if p.verified {
                    verified_evicted = true;
                    cmds.push(RoomCommand::EmitPeerLeft {
                        peer_id: id.clone(),
                    });
                }
                self.record_departed_floor(id.clone(), p);
            }
            self.unverified_order.retain(|u| u != &id);
        }
        if verified_evicted {
            self.rotate_skey_with_reason(now_ms, rng, true, &mut cmds);
        }
        let _ = self.evict_invalid_delegated_peers(now_ms, rng, &mut cmds);
        Ok(cmds)
    }

    /// Imports an already-validated `RevocationStore`, rejecting stores that revoke the local identity.
    pub fn import_revocations_from_store(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        store: &RevocationStore,
    ) -> Result<Vec<RoomCommand>, CoreError> {
        if let Some(cert) = self.identity.as_ref().and_then(|id| id.delegation()) {
            if store.is_cert_revoked(&self.cfg, cert) {
                return Err(CoreError::InvalidInput(
                    "local delegated identity has been revoked",
                ));
            }
        }
        self.sync_from_revocations(now_ms, rng, store)
    }

    /// Verifies, applies locally, and broadcasts a revocation tombstone.
    pub fn send_revocation(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        tombstone: RevocationTombstone,
    ) -> Result<Vec<RoomCommand>, CoreError> {
        let tomb_root = verify_revocation_tombstone(&self.cfg, &tombstone)
            .ok_or(CoreError::InvalidInput("invalid revocation tombstone"))?;
        let is_self_root = self
            .identity
            .as_ref()
            .and_then(|id| id.root_fingerprint())
            .is_some_and(|r| r == tomb_root);
        let mut cmds = Vec::new();
        if !self.self_delegation_usable(now_ms) && !is_self_root {
            return Err(CoreError::InvalidInput(
                "local delegated identity expired or revoked",
            ));
        }
        let inner = json!({ "kind": "revoke", "tombstone": tombstone }).to_string();
        self.apply_revocation(tombstone, false, now_ms, rng, &mut cmds)?;
        if self.limits.cover_traffic.enabled && self.limits.cover_traffic.shape_real_traffic {
            self.enqueue_shaped(
                QueuedOutbound::Json {
                    json: inner,
                    target: None,
                },
                &mut cmds,
            );
        } else {
            self.flush_data_json(&inner, now_ms, rng, &mut cmds);
        }
        Ok(cmds)
    }

    /// Verifies and applies a revocation tombstone directly into this room engine.
    pub fn ingest_revocation(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        tombstone: RevocationTombstone,
    ) -> Result<Vec<RoomCommand>, CoreError> {
        let _ = verify_revocation_tombstone(&self.cfg, &tombstone)
            .ok_or(CoreError::InvalidInput("invalid revocation tombstone"))?;
        let mut cmds = Vec::new();
        self.apply_revocation(tombstone, false, now_ms, rng, &mut cmds)?;
        Ok(cmds)
    }

    /// Imports a serialized `RevocationStore` without emitting per-tombstone events.
    /// Rejects malformed stores or stores that revoke the local delegated identity.
    pub fn import_revocations(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        store_json: &str,
    ) -> Result<Vec<RoomCommand>, CoreError> {
        let store = RevocationStore::from_json(&self.cfg, store_json)?;
        self.import_revocations_from_store(now_ms, rng, &store)
    }

    fn is_overflow_revoked(&self, del: &PeerDelegationInfo) -> bool {
        self.overflow_revocations.iter().any(|o| {
            o.root_hex == del.root.hex
                && (del.serial < o.min_valid_serial
                    || o.revoked_serial == Some(del.serial)
                    || o.revoked_device_hex.as_deref() == Some(del.device.hex.as_str()))
        })
    }

    fn record_overflow_revocation(&mut self, root_hex: &str, tombstone: &RevocationTombstone) {
        let entry = OverflowRevocation {
            root_hex: root_hex.to_string(),
            revoked_device_hex: tombstone.revoked_device_hex.clone(),
            revoked_serial: tombstone.revoked_serial,
            min_valid_serial: tombstone.min_valid_serial,
        };
        if self.overflow_revocations.contains(&entry) {
            return;
        }
        if self.overflow_revocations.len() >= MAX_OVERFLOW_REVOCATIONS {
            self.overflow_revocations.pop_front();
        }
        self.overflow_revocations.push_back(entry);
    }

    fn peer_delegation_invalid(&self, peer_id: &str, now_ms: u64) -> bool {
        let now_s = now_ms / 1000;
        self.peers
            .get(peer_id)
            .and_then(|p| p.delegation.as_ref())
            .is_some_and(|d| {
                now_s >= d.expires_at
                    || self.revocations.is_delegation_revoked(d)
                    || self.is_overflow_revoked(d)
                    || !self.revocations.can_record_revocation(&d.root.hex)
            })
    }

    fn evict_invalid_delegated_peers(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> bool {
        let now_s = now_ms / 1000;
        let bad: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, p)| {
                p.delegation.as_ref().is_some_and(|d| {
                    now_s >= d.expires_at
                        || self.revocations.is_delegation_revoked(d)
                        || self.is_overflow_revoked(d)
                        || !self.revocations.can_record_revocation(&d.root.hex)
                })
            })
            .map(|(id, _)| id.clone())
            .collect();
        let mut verified_evicted = false;
        for id in bad {
            if let Some(p) = self.peers.remove(&id) {
                if p.dc_created_relay_only.is_some() || p.dc_open {
                    cmds.push(RoomCommand::ClosePeerConnection {
                        peer_id: id.clone(),
                    });
                }
                if p.verified {
                    verified_evicted = true;
                    cmds.push(RoomCommand::EmitPeerLeft {
                        peer_id: id.clone(),
                    });
                }
                self.record_departed_floor(id.clone(), p);
            }
            self.unverified_order.retain(|u| u != &id);
        }
        if verified_evicted {
            self.rotate_skey_with_reason(now_ms, rng, true, cmds);
        }
        verified_evicted
    }

    fn tombstone_matches_delegation(
        root_hex: &str,
        tombstone: &RevocationTombstone,
        d: &PeerDelegationInfo,
    ) -> bool {
        if d.root.hex != root_hex {
            return false;
        }
        d.serial < tombstone.min_valid_serial
            || tombstone.revoked_serial == Some(d.serial)
            || tombstone.revoked_device_hex.as_deref() == Some(d.device.hex.as_str())
    }

    fn evict_matching_tombstone_peers(
        &mut self,
        root_hex: &str,
        tombstone: &RevocationTombstone,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> bool {
        let bad: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, p)| {
                p.delegation
                    .as_ref()
                    .is_some_and(|d| Self::tombstone_matches_delegation(root_hex, tombstone, d))
            })
            .map(|(id, _)| id.clone())
            .collect();
        let mut verified_evicted = false;
        for id in bad {
            if let Some(p) = self.peers.remove(&id) {
                if p.dc_created_relay_only.is_some() || p.dc_open {
                    cmds.push(RoomCommand::ClosePeerConnection {
                        peer_id: id.clone(),
                    });
                }
                if p.verified {
                    verified_evicted = true;
                    cmds.push(RoomCommand::EmitPeerLeft {
                        peer_id: id.clone(),
                    });
                }
                self.record_departed_floor(id.clone(), p);
            }
            self.unverified_order.retain(|u| u != &id);
        }
        if verified_evicted {
            self.rotate_skey_with_reason(now_ms, rng, true, cmds);
        }
        verified_evicted
    }

    fn apply_revocation(
        &mut self,
        tombstone: RevocationTombstone,
        require_tracked: bool,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> Result<bool, CoreError> {
        let active = self.active_peer_roots();
        let root = match self.revocations.ingest_with_root_protecting(
            &self.cfg,
            &tombstone,
            require_tracked,
            &active,
        ) {
            Ok(Some(r)) => r,
            Ok(None) => return Ok(false),
            Err(e) => {
                // Fail closed on live peers and self-delegation even when the store is at capacity,
                // returning Ok(true) whenever commands were produced so callers always dispatch them.
                if matches!(e, CoreError::PayloadTooLarge) {
                    let Some(vroot) = verify_revocation_tombstone(&self.cfg, &tombstone) else {
                        return Err(CoreError::InvalidInput("invalid revocation tombstone"));
                    };
                    if require_tracked && !self.revocations.is_tracked_root_with_active(&vroot.hex, &active) {
                        return Ok(false);
                    }
                    let mut affected_self = false;
                    if !self.self_delegation_revoked {
                        if let Some(cert) = self.identity.as_ref().and_then(|id| id.delegation()) {
                            if let (Ok(red), Ok(rml), Ok(ded), Ok(dml)) = (
                                URL_SAFE_NO_PAD.decode(&cert.root_ed_pub),
                                URL_SAFE_NO_PAD.decode(&cert.root_mldsa_pub),
                                URL_SAFE_NO_PAD.decode(&cert.device_ed_pub),
                                URL_SAFE_NO_PAD.decode(&cert.device_mldsa_pub),
                            ) {
                                if let (Ok(red), Ok(rml), Ok(ded), Ok(dml)) = (
                                    <[u8; ED25519_PUB_LEN]>::try_from(red.as_slice()),
                                    <[u8; MLDSA65_PUB_LEN]>::try_from(rml.as_slice()),
                                    <[u8; ED25519_PUB_LEN]>::try_from(ded.as_slice()),
                                    <[u8; MLDSA65_PUB_LEN]>::try_from(dml.as_slice()),
                                ) {
                                    let rfp = crate::identity::fingerprint(&red, &rml);
                                    let dfp = crate::identity::fingerprint(&ded, &dml);
                                    if rfp.hex == vroot.hex
                                        && (cert.serial < tombstone.min_valid_serial
                                            || tombstone.revoked_serial == Some(cert.serial)
                                            || tombstone.revoked_device_hex.as_deref()
                                                == Some(dfp.hex.as_str()))
                                    {
                                        self.self_delegation_revoked = true;
                                        affected_self = true;
                                    }
                                }
                            }
                        }
                    }
                    let evicted_live = self.evict_matching_tombstone_peers(
                        &vroot.hex, &tombstone, now_ms, rng, cmds,
                    );
                    self.record_overflow_revocation(&vroot.hex, &tombstone);
                    if affected_self || evicted_live {
                        cmds.push(RoomCommand::EmitIdentityRevoked {
                            root: vroot,
                            tombstone,
                        });
                        if affected_self {
                            let _ = self.check_self_delegation(now_ms, cmds);
                        }
                        return Ok(true);
                    }
                }
                return Err(e);
            }
        };
        cmds.push(RoomCommand::EmitIdentityRevoked {
            root: root.clone(),
            tombstone,
        });
        let _ = self.check_self_delegation(now_ms, cmds);
        if self.evict_invalid_delegated_peers(now_ms, rng, cmds) {
            let _ = self.revocations.auto_pin_root(&root.hex);
        }
        Ok(true)
    }

    pub fn peer_allow_direct(&self, peer_id: &str) -> bool {
        let Some(peer) = self.peers.get(peer_id) else {
            return false;
        };
        if !peer.verified {
            return false;
        }
        match self.ip_privacy {
            IpPrivacy::WsOnly | IpPrivacy::TurnOnly => false,
            IpPrivacy::TrustedDirect => peer.trusted_direct,
            IpPrivacy::Direct => true,
        }
    }

    fn peer_can_attempt_webrtc(&self, peer_id: &str) -> bool {
        if !self.peers.get(peer_id).is_some_and(|p| p.verified) {
            return false;
        }
        match self.ip_privacy {
            IpPrivacy::WsOnly => false,
            IpPrivacy::TurnOnly => self.has_turn_servers,
            IpPrivacy::TrustedDirect => self.peer_allow_direct(peer_id) || self.has_turn_servers,
            IpPrivacy::Direct => true,
        }
    }

    fn is_offerer(&self, peer_id: &str) -> bool {
        self.self_peer_id.as_str() < peer_id
    }

    fn seal_control_to(&mut self, to: &str, inner_json: &str) -> Option<RoomCommand> {
        let k_sig = derive_sig_key(&self.secret, &self.cfg, &self.self_peer_id).ok()?;
        let env = seal_control(
            &self.cfg,
            &self.room_id,
            &self.self_peer_id,
            to,
            &k_sig,
            &mut self.control_sealer,
            inner_json,
        )
        .ok()?;
        Some(RoomCommand::SendWsSignal {
            to: to.to_string(),
            payload: env.to_json_string(),
        })
    }

    fn build_hello_json(&self) -> String {
        let mut obj = serde_json::Map::new();
        obj.insert("kind".to_string(), json!("hello"));
        obj.insert("rk".to_string(), json!(self.ephemeral_kem.public_b64url()));
        if let Some(ref assertion) = self.self_assertion {
            obj.insert(
                "id".to_string(),
                serde_json::to_value(assertion).expect("assertion json"),
            );
        }
        Value::Object(obj).to_string()
    }

    fn record_departed_floor(&mut self, id: String, peer: PeerState) {
        let prior_identity = peer.identity.or(peer.expected_identity);
        if !peer.verified
            && prior_identity.is_none()
            && peer.control_replay.is_empty()
            && peer.inbound_skey.is_none()
            && peer.min_skey_gen == 0
            && peer.retired_skey_epochs.is_empty()
        {
            return;
        }
        let (last_skey_gen, mut retired_skey_epochs) = match peer.inbound_skey {
            Some(ref sk) => (sk.gen().max(peer.min_skey_gen), sk.retired_epochs().clone()),
            None => (peer.min_skey_gen, peer.retired_skey_epochs),
        };
        if let Some(ref sk) = peer.inbound_skey {
            let ep = sk.epoch();
            if !retired_skey_epochs.contains(&ep) {
                retired_skey_epochs.push_back(ep);
            }
        }
        let (last_dskey_gen, mut retired_dskey_epochs) = match peer.inbound_dskey {
            Some(ref dsk) => (
                dsk.gen().max(peer.min_dskey_gen),
                dsk.retired_epochs().clone(),
            ),
            None => (peer.min_dskey_gen, peer.retired_dskey_epochs),
        };
        if let Some(ref dsk) = peer.inbound_dskey {
            let ep = dsk.epoch();
            if !retired_dskey_epochs.contains(&ep) {
                retired_dskey_epochs.push_back(ep);
            }
        }
        if !self.departed_peers.contains_key(&id) {
            if self.departed_order.len() >= MAX_DEPARTED_PEERS {
                if let Some(oldest) = self.departed_order.pop_front() {
                    self.departed_peers.remove(&oldest);
                }
            }
            self.departed_order.push_back(id.clone());
        }
        self.departed_peers.insert(
            id,
            DepartedPeerFloor {
                control_replay: peer.control_replay,
                last_skey_gen,
                retired_skey_epochs,
                last_dskey_gen,
                retired_dskey_epochs,
                prior_identity,
            },
        );
    }

    fn send_skey_to(&mut self, to: &str, now_ms: u64, rng: &mut dyn EntropySource) -> Option<RoomCommand> {
        self.send_skey_to_with_purge(to, false, now_ms, rng)
    }

    fn send_skey_to_with_purge(
        &mut self,
        to: &str,
        purge_prior: bool,
        now_ms: u64,
        rng: &mut dyn EntropySource,
    ) -> Option<RoomCommand> {
        if !self.self_delegation_usable(now_ms) {
            self.clear_outbound_queues();
            return None;
        }
        let rk = self.peers.get(to)?.rk?;
        let mut msg = self
            .outbound_skey
            .wrap_for_peer(&self.cfg, &self.room_id, &self.self_peer_id, to, &rk, rng)
            .ok()?;
        msg.purge_prior = purge_prior;
        if let Some(ref id) = self.identity {
            let sig = id
                .sign_skey(
                    &self.cfg,
                    &self.room_id,
                    &self.self_peer_id,
                    &self.outbound_skey.epoch(),
                    self.outbound_skey.gen(),
                    self.outbound_skey.counter(),
                    self.outbound_skey.spk(),
                    rng,
                )
                .ok()?;
            msg.id_sig = Some(sig);
        }
        let json = serde_json::to_string(&msg).ok()?;
        let cmd = self.seal_control_to(to, &json)?;
        if let Some(p) = self.peers.get_mut(to) {
            p.skey_sent_epoch = Some(self.outbound_skey.epoch());
        }
        Some(cmd)
    }

    fn ensure_dskey_for_peer(
        &mut self,
        to: &str,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> Result<(), CoreError> {
        let needs_init_or_rotate = {
            let Some(p) = self.peers.get(to) else {
                return Err(CoreError::PeerNotVerified);
            };
            if !p.verified || p.rk.is_none() {
                return Err(CoreError::PeerNotVerified);
            }
            match p.outbound_dskey.as_ref() {
                None => true,
                Some(dsk) => dsk.needs_rotation(
                    now_ms,
                    self.limits.skey_rotate_frames,
                    self.limits.skey_rotate_age_ms,
                ),
            }
        };
        let next_gen = if needs_init_or_rotate {
            self.next_dskey_gen = self.next_dskey_gen.saturating_add(1);
            Some(self.next_dskey_gen)
        } else {
            None
        };
        let (rk, epoch, gen, counter, spk, msg_no_sig) = {
            let p = self.peers.get_mut(to).ok_or(CoreError::PeerNotVerified)?;
            if let Some(g) = next_gen {
                p.outbound_dskey = Some(OutboundSenderKey::generate_with_gen(g, now_ms, rng));
                p.dskey_sent_epoch = None;
            }
            let dsk = p.outbound_dskey.as_ref().ok_or(CoreError::PeerNotVerified)?;
            if p.dskey_sent_epoch == Some(dsk.epoch()) {
                return Ok(());
            }
            let rk = p.rk.ok_or(CoreError::PeerNotVerified)?;
            let msg = dsk.wrap_direct_for_peer(
                &self.cfg,
                &self.room_id,
                &self.self_peer_id,
                to,
                &rk,
                rng,
            )?;
            (rk, dsk.epoch(), dsk.gen(), dsk.counter(), *dsk.spk(), msg)
        };
        let _ = rk;
        let mut msg = msg_no_sig;
        if let Some(ref id) = self.identity {
            let sig = id.sign_dskey(
                &self.cfg,
                &self.room_id,
                &self.self_peer_id,
                to,
                &epoch,
                gen,
                counter,
                &spk,
                rng,
            )?;
            msg.id_sig = Some(sig);
        }
        let json = serde_json::to_string(&msg)
            .map_err(|_| CoreError::CryptoFailure("failed to serialize dskey"))?;
        if let Some(cmd) = self.seal_control_to(to, &json) {
            cmds.push(cmd);
            if let Some(p) = self.peers.get_mut(to) {
                p.dskey_sent_epoch = Some(epoch);
            }
        }
        Ok(())
    }

    /// Drains any deferred engine commands queued during failed unicast calls (e.g., delegation
    /// eviction and Sender Key rotation commands).
    pub fn drain_pending_commands(&mut self) -> Vec<RoomCommand> {
        std::mem::take(&mut self.pending_eviction_cmds)
    }

    /// Sends a unicast E2E JSON payload strictly to verified peer `to` using a dedicated
    /// pairwise post-quantum Sender Key (`dskey`), leaving other room members' Sender Keys untouched.
    pub fn send_json_to(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        to: &str,
        payload: Value,
    ) -> Result<Vec<RoomCommand>, CoreError> {
        if !self.self_delegation_usable(now_ms) {
            self.clear_outbound_queues();
            return Err(CoreError::InvalidInput(
                "local delegated identity expired or revoked",
            ));
        }
        if !is_valid_peer_id(to) || to == self.self_peer_id {
            return Err(CoreError::InvalidPeerId);
        }
        if self.peer_delegation_invalid(to, now_ms) {
            let mut ev = Vec::new();
            self.evict_invalid_delegated_peers(now_ms, rng, &mut ev);
            self.pending_eviction_cmds.extend(ev);
            return Err(CoreError::PeerNotVerified);
        }
        if !self
            .peers
            .get(to)
            .is_some_and(|p| p.verified && p.rk.is_some())
        {
            return Err(CoreError::PeerNotVerified);
        }
        let mut cmds = self.drain_pending_commands();
        let inner = json!({ "kind": "msg", "payload": payload }).to_string();
        if self.limits.cover_traffic.enabled && self.limits.cover_traffic.shape_real_traffic {
            self.enqueue_shaped(
                QueuedOutbound::Json {
                    json: inner,
                    target: Some(to.to_string()),
                },
                &mut cmds,
            );
            return Ok(cmds);
        }
        self.flush_direct_json(to, &inner, now_ms, rng, &mut cmds)?;
        Ok(cmds)
    }

    /// Sends a unicast E2E binary payload strictly to verified peer `to` using a dedicated
    /// pairwise post-quantum Sender Key (`dskey` / `0x03`).
    pub fn send_binary_to(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        to: &str,
        data: &[u8],
    ) -> Result<Vec<RoomCommand>, CoreError> {
        if !self.self_delegation_usable(now_ms) {
            self.clear_outbound_queues();
            return Err(CoreError::InvalidInput(
                "local delegated identity expired or revoked",
            ));
        }
        if !is_valid_peer_id(to) || to == self.self_peer_id {
            return Err(CoreError::InvalidPeerId);
        }
        if self.peer_delegation_invalid(to, now_ms) {
            let mut ev = Vec::new();
            self.evict_invalid_delegated_peers(now_ms, rng, &mut ev);
            self.pending_eviction_cmds.extend(ev);
            return Err(CoreError::PeerNotVerified);
        }
        if !self
            .peers
            .get(to)
            .is_some_and(|p| p.verified && p.rk.is_some())
        {
            return Err(CoreError::PeerNotVerified);
        }
        let mut cmds = self.drain_pending_commands();
        if self.limits.cover_traffic.enabled && self.limits.cover_traffic.shape_real_traffic {
            self.enqueue_shaped(
                QueuedOutbound::Binary {
                    data: data.to_vec(),
                    target: Some(to.to_string()),
                },
                &mut cmds,
            );
            return Ok(cmds);
        }
        self.flush_direct_binary(to, data, now_ms, rng, &mut cmds)?;
        Ok(cmds)
    }

    fn flush_direct_json(
        &mut self,
        to: &str,
        inner_json: &str,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> Result<(), CoreError> {
        self.ensure_dskey_for_peer(to, now_ms, rng, cmds)?;
        let dc_open = self.peers.get(to).ok_or(CoreError::PeerNotVerified)?.dc_open;
        let max_slice = if dc_open {
            dc_slice_size()
        } else {
            relay_slice_size(self.limits.max_frame_bytes)
        };
        let frames: Vec<String> = if inner_json.len() <= max_slice {
            vec![inner_json.to_string()]
        } else {
            split_into_chunks(ChunkEncoding::Json, inner_json.as_bytes(), max_slice)
                .into_iter()
                .filter_map(|c| serde_json::to_string(&c).ok())
                .collect()
        };
        let cfg = self.cfg.clone();
        let room_id = self.room_id.clone();
        let from = self.self_peer_id.clone();
        for f in frames {
            // Rotate mid-loop if a large chunked transfer nears counter or frame thresholds.
            self.ensure_dskey_for_peer(to, now_ms, rng, cmds)?;
            let peer = self.peers.get_mut(to).ok_or(CoreError::PeerNotVerified)?;
            let dsk = peer
                .outbound_dskey
                .as_mut()
                .ok_or(CoreError::PeerNotVerified)?;
            if let Ok(env) = dsk.seal_direct_json(&cfg, &room_id, &from, to, &f) {
                let wire = env.to_json_string();
                if dc_open {
                    cmds.push(RoomCommand::SendDcText {
                        to: to.to_string(),
                        text: wire,
                    });
                } else {
                    cmds.push(RoomCommand::SendWsSignal {
                        to: to.to_string(),
                        payload: wire,
                    });
                }
            }
        }
        Ok(())
    }

    fn flush_direct_binary(
        &mut self,
        to: &str,
        data: &[u8],
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> Result<(), CoreError> {
        self.ensure_dskey_for_peer(to, now_ms, rng, cmds)?;
        let dc_open = self.peers.get(to).ok_or(CoreError::PeerNotVerified)?.dc_open;
        let cfg = self.cfg.clone();
        let room_id = self.room_id.clone();
        let from = self.self_peer_id.clone();
        if dc_open && data.len() <= MAX_BINARY_DC_PAYLOAD {
            let peer = self.peers.get_mut(to).ok_or(CoreError::PeerNotVerified)?;
            let dsk = peer
                .outbound_dskey
                .as_mut()
                .ok_or(CoreError::PeerNotVerified)?;
            if let Ok(frame) = dsk.seal_direct_binary(&cfg, &room_id, &from, to, data) {
                cmds.push(RoomCommand::SendDcBinary {
                    to: to.to_string(),
                    data: frame,
                });
            }
            return Ok(());
        }
        let max_slice = if dc_open {
            dc_slice_size()
        } else {
            relay_slice_size(self.limits.max_frame_bytes)
        };
        if !dc_open && data.len() <= max_slice {
            let inner = json!({ "kind": "bin", "d": STANDARD.encode(data) }).to_string();
            let peer = self.peers.get_mut(to).ok_or(CoreError::PeerNotVerified)?;
            let dsk = peer
                .outbound_dskey
                .as_mut()
                .ok_or(CoreError::PeerNotVerified)?;
            if let Ok(env) = dsk.seal_direct_json(&cfg, &room_id, &from, to, &inner) {
                cmds.push(RoomCommand::SendWsSignal {
                    to: to.to_string(),
                    payload: env.to_json_string(),
                });
            }
            return Ok(());
        }
        let chunks = split_into_chunks(ChunkEncoding::Bin, data, max_slice);
        for c in chunks {
            self.ensure_dskey_for_peer(to, now_ms, rng, cmds)?;
            if let Ok(cj) = serde_json::to_string(&c) {
                let peer = self.peers.get_mut(to).ok_or(CoreError::PeerNotVerified)?;
                let dsk = peer
                    .outbound_dskey
                    .as_mut()
                    .ok_or(CoreError::PeerNotVerified)?;
                if let Ok(env) = dsk.seal_direct_json(&cfg, &room_id, &from, to, &cj) {
                    let wire = env.to_json_string();
                    if dc_open {
                        cmds.push(RoomCommand::SendDcText {
                            to: to.to_string(),
                            text: wire,
                        });
                    } else {
                        cmds.push(RoomCommand::SendWsSignal {
                            to: to.to_string(),
                            payload: wire,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    fn rotate_skey(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        self.rotate_skey_with_reason(now_ms, rng, false, cmds);
    }

    fn rotate_skey_with_reason(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        purge_prior: bool,
        cmds: &mut Vec<RoomCommand>,
    ) {
        self.next_skey_gen = self.next_skey_gen.saturating_add(1);
        self.outbound_skey = OutboundSenderKey::generate_with_gen(self.next_skey_gen, now_ms, rng);
        self.media_key_exported = self.media_enabled;
        if purge_prior {
            for p in self.peers.values_mut() {
                p.pending_media_purge = true;
            }
        }
        let recipients: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, p)| p.verified && p.rk.is_some())
            .map(|(id, _)| id.clone())
            .collect();
        for to in recipients {
            if let Some(cmd) = self.send_skey_to_with_purge(&to, purge_prior, now_ms, rng) {
                cmds.push(cmd);
            }
        }
        if self.media_enabled && self.self_delegation_usable(now_ms) {
            cmds.push(RoomCommand::EmitMediaEpochChanged {
                peer_id: self.self_peer_id.clone(),
                epoch: STANDARD.encode(self.outbound_skey.epoch()),
                gen: self.outbound_skey.gen(),
                purge_prior,
            });
        }
    }

    pub fn media_enabled(&self) -> bool {
        self.media_enabled
    }

    /// Enables or disables real-time media epoch tracking. Enabling rotates the local Sender Key
    /// if `counter > 0` or a media key was already exported for the current epoch, preventing
    /// nonce reuse and preserving late-joiner forward secrecy.
    pub fn enable_media(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        enabled: bool,
    ) -> Vec<RoomCommand> {
        let mut cmds = Vec::new();
        if !enabled {
            self.media_enabled = false;
            if self.media_key_exported {
                self.rotate_skey_with_reason(now_ms, rng, false, &mut cmds);
            }
            return cmds;
        }
        if !self.check_self_delegation(now_ms, &mut cmds) {
            return cmds;
        }
        self.media_enabled = true;
        if self.outbound_skey.counter() > 0 || self.media_key_exported {
            self.rotate_skey_with_reason(now_ms, rng, false, &mut cmds);
        } else {
            self.media_key_exported = true;
            cmds.push(RoomCommand::EmitMediaEpochChanged {
                peer_id: self.self_peer_id.clone(),
                epoch: STANDARD.encode(self.outbound_skey.epoch()),
                gen: self.outbound_skey.gen(),
                purge_prior: false,
            });
        }
        for (pid, p) in &self.peers {
            if p.verified && p.rk.is_some() && !self.peer_delegation_invalid(pid, now_ms) {
                if let Some(ref sk) = p.inbound_skey {
                    if sk.media_secret().is_some() {
                        cmds.push(RoomCommand::EmitMediaEpochChanged {
                            peer_id: pid.clone(),
                            epoch: STANDARD.encode(sk.epoch()),
                            gen: sk.gen(),
                            purge_prior: false,
                        });
                    }
                }
            }
        }
        cmds
    }

    /// Rotates the local Sender Key and media epoch without purging prior grace windows.
    pub fn rotate_media_epoch(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
    ) -> Vec<RoomCommand> {
        let mut cmds = Vec::new();
        if !self.check_self_delegation(now_ms, &mut cmds) {
            return cmds;
        }
        self.rotate_skey_with_reason(now_ms, rng, false, &mut cmds);
        cmds
    }

    fn local_member_commitment(&self) -> Result<[u8; 32], CoreError> {
        match self.identity.as_ref() {
            Some(id) => {
                let eff_fp = id.effective_fingerprint();
                let cert_hash = match id.delegation() {
                    Some(cert) => Some(
                        delegation_cert_hash(&self.cfg, cert)
                            .ok_or(CoreError::InvalidInput("invalid delegation certificate"))?,
                    ),
                    None => None,
                };
                let bind = MemberIdentityBind {
                    effective_root_fp_hex: &eff_fp.hex,
                    device_ed_pub: id.ed_pub(),
                    device_mldsa_pub: id.mldsa_pub(),
                    cert_hash: cert_hash.as_ref(),
                };
                member_media_commitment(
                    &self.self_peer_id,
                    self.ephemeral_kem.public_bytes(),
                    Some(&bind),
                )
            }
            None => member_media_commitment(
                &self.self_peer_id,
                self.ephemeral_kem.public_bytes(),
                None,
            ),
        }
    }

    fn peer_member_commitment(&self, peer_id: &str) -> Option<[u8; 32]> {
        let peer = self.peers.get(peer_id)?;
        if !peer.verified {
            return None;
        }
        let rk = peer.rk.as_ref()?;
        match (&peer.identity, &peer.identity_keys) {
            (Some(fp), Some((ed, ml))) => {
                let bind = MemberIdentityBind {
                    effective_root_fp_hex: &fp.hex,
                    device_ed_pub: ed,
                    device_mldsa_pub: ml,
                    cert_hash: peer.delegation_cert_hash.as_ref(),
                };
                member_media_commitment(peer_id, rk, Some(&bind)).ok()
            }
            (None, None) => member_media_commitment(peer_id, rk, None).ok(),
            _ => None,
        }
    }

    /// Exports the local sender's current `MediaEpochKey` if local delegation is usable.
    pub fn outbound_media_key(&mut self, now_ms: u64) -> Result<MediaEpochKey, CoreError> {
        if !self.self_delegation_usable(now_ms) {
            return Err(CoreError::InvalidInput(
                "local delegated identity expired or revoked",
            ));
        }
        let commit = self.local_member_commitment()?;
        let key = derive_media_epoch_key(
            &self.cfg,
            &self.room_id,
            &self.self_peer_id,
            self.outbound_skey.epoch(),
            self.outbound_skey.gen(),
            self.outbound_skey.spk(),
            &commit,
            self.outbound_skey.media_secret(),
        )?;
        self.media_key_exported = true;
        Ok(key)
    }

    /// Sends a pairwise E2E-encrypted, firewall-scrubbed media WebRTC signaling payload to `to`.
    pub fn send_media_signal(&mut self, now_ms: u64, to: &str, payload: &Value) -> Vec<RoomCommand> {
        let mut cmds = Vec::new();
        if !is_valid_peer_id(to) || to == self.self_peer_id {
            return cmds;
        }
        if !self.check_self_delegation(now_ms, &mut cmds) {
            return cmds;
        }
        let policy = self.peer_media_rtc_policy(to, now_ms);
        if !policy.allowed {
            return cmds;
        }
        let Some(clean) = sanitize_media_signal_payload(payload, !policy.relay_only) else {
            return cmds;
        };
        let inner = json!({ "kind": "media_sig", "sig": clean }).to_string();
        if let Some(cmd) = self.seal_control_to(to, &inner) {
            cmds.push(cmd);
        }
        cmds
    }

    /// Exports a verified peer's current `MediaEpochKey` if present, unrevoked, and `counter == 0`-originated.
    pub fn inbound_media_key(&self, peer_id: &str, now_ms: u64) -> Option<MediaEpochKey> {
        if !self.self_delegation_usable(now_ms) || self.peer_delegation_invalid(peer_id, now_ms) {
            return None;
        }
        let peer = self.peers.get(peer_id)?;
        if !peer.verified {
            return None;
        }
        let sk = peer.inbound_skey.as_ref()?;
        let media_secret = sk.media_secret()?;
        let commit = self.peer_member_commitment(peer_id)?;
        derive_media_epoch_key(
            &self.cfg,
            &self.room_id,
            peer_id,
            sk.epoch(),
            sk.gen(),
            sk.spk(),
            &commit,
            media_secret,
        )
        .ok()
    }

    /// Returns whether WebRTC media is permitted with `peer_id` and whether it must use `relay`-only ICE.
    pub fn peer_media_rtc_policy(&self, peer_id: &str, now_ms: u64) -> MediaRtcPolicy {
        if !self.self_delegation_usable(now_ms) || self.peer_delegation_invalid(peer_id, now_ms) {
            return MediaRtcPolicy {
                allowed: false,
                relay_only: true,
            };
        }
        let Some(peer) = self.peers.get(peer_id) else {
            return MediaRtcPolicy {
                allowed: false,
                relay_only: true,
            };
        };
        if !peer.verified {
            return MediaRtcPolicy {
                allowed: false,
                relay_only: true,
            };
        }
        let verified = self.verified_peers();
        let allowed = self.peer_can_attempt_webrtc(peer_id)
            && allows_direct_in_mesh(
                &self.self_peer_id,
                peer_id,
                &verified,
                self.limits.max_direct_peers,
            );
        let relay_only = !self.peer_allow_direct(peer_id);
        MediaRtcPolicy { allowed, relay_only }
    }

    /// Returns the 60-digit pairwise media safety number strictly when both peers have valid
    /// non-expired, unrevoked hybrid identities.
    pub fn peer_safety_number(&self, peer_id: &str, now_ms: u64) -> Option<Vec<String>> {
        if self.identity.is_none() || !self.self_delegation_usable(now_ms) {
            return None;
        }
        if self.peer_delegation_invalid(peer_id, now_ms) {
            return None;
        }
        let peer = self.peers.get(peer_id)?;
        if !peer.verified || peer.identity.is_none() || peer.identity_keys.is_none() {
            return None;
        }
        let mine = self.local_member_commitment().ok()?;
        let theirs = self.peer_member_commitment(peer_id)?;
        compute_peer_safety_number(&self.cfg, &self.room_id, &mine, &theirs).ok()
    }

    /// Returns the 60-digit group media safety number strictly when the local peer and every
    /// currently verified peer hold valid, non-expired, unrevoked hybrid identities.
    pub fn media_safety_number(&self, now_ms: u64) -> Option<Vec<String>> {
        if self.identity.is_none() || !self.self_delegation_usable(now_ms) {
            return None;
        }
        let mut commits = vec![self.local_member_commitment().ok()?];
        let verified = self.verified_peers();
        if verified.is_empty() {
            return None;
        }
        for pid in verified {
            if self.peer_delegation_invalid(&pid, now_ms) {
                return None;
            }
            let p = self.peers.get(&pid)?;
            if p.identity.is_none() || p.identity_keys.is_none() {
                return None;
            }
            commits.push(self.peer_member_commitment(&pid)?);
        }
        compute_group_safety_number(&self.cfg, &self.room_id, &commits).ok()
    }

    fn maybe_initiate_webrtc(
        &mut self,
        peer_id: &str,
        now_ms: u64,
        cmds: &mut Vec<RoomCommand>,
    ) {
        if !self.peer_can_attempt_webrtc(peer_id) {
            return;
        }
        let verified = self.verified_peers();
        if !allows_direct_in_mesh(
            &self.self_peer_id,
            peer_id,
            &verified,
            self.limits.max_direct_peers,
        ) {
            return;
        }
        let allow_direct = self.peer_allow_direct(peer_id);
        let relay_only = !allow_direct;
        let is_offerer = self.is_offerer(peer_id);
        let Some(peer) = self.peers.get_mut(peer_id) else {
            return;
        };
        if !peer.verified || peer.dc_open || peer.dc_created_relay_only.is_some() {
            return;
        }
        if is_offerer {
            peer.rtc_neg_id = peer.rtc_neg_id.wrapping_add(1).max(1);
        }
        peer.dc_created_relay_only = Some(relay_only);
        peer.pc_answered_offer = false;
        peer.dc_negotiation_started_ms = Some(now_ms);
        cmds.push(RoomCommand::CreatePeerConnection {
            peer_id: peer_id.to_string(),
            channel_label: self.cfg.channel_label().to_string(),
            relay_only,
            ice_restart: false,
        });
        if is_offerer {
            cmds.push(RoomCommand::CreateOffer {
                peer_id: peer_id.to_string(),
            });
        }
    }

    fn emit_restart_ask(
        &mut self,
        peer_id: &str,
        desired_relay_only: bool,
        take_dropped: bool,
        cmds: &mut Vec<RoomCommand>,
    ) {
        let (ans_neg_id, dropped_neg_id) = self
            .peers
            .get(peer_id)
            .map(|p| {
                (
                    p.rtc_neg_id,
                    if take_dropped {
                        p.dropped_offer_neg_id
                    } else {
                        0
                    },
                )
            })
            .unwrap_or((0, 0));
        let mut ask_obj = json!({
            "kind": "restart",
            "ask": true,
            "relay_only": desired_relay_only,
            "ans_neg_id": ans_neg_id,
        });
        if dropped_neg_id > 0 {
            ask_obj["dropped_neg_id"] = json!(dropped_neg_id);
        }
        if let Some(cmd) = self.seal_control_to(peer_id, &ask_obj.to_string()) {
            if take_dropped && dropped_neg_id > 0 {
                if let Some(p) = self.peers.get_mut(peer_id) {
                    p.dropped_offer_neg_id = 0;
                }
            }
            cmds.push(cmd);
        }
    }

    fn ensure_skey_for_send(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        if self.outbound_skey.needs_rotation(
            now_ms,
            self.limits.skey_rotate_frames,
            self.limits.skey_rotate_age_ms,
        ) {
            self.rotate_skey(now_ms, rng, cmds);
        }
    }

    fn ready_data_recipients(&self) -> Vec<(String, bool)> {
        let cur_epoch = self.outbound_skey.epoch();
        self.peers
            .iter()
            .filter(|(_, p)| p.verified && p.skey_sent_epoch == Some(cur_epoch))
            .map(|(id, p)| (id.clone(), p.dc_open))
            .collect()
    }

    fn flush_data_json(
        &mut self,
        inner_json: &str,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        self.ensure_skey_for_send(now_ms, rng, cmds);
        let recipients = self.ready_data_recipients();
        if recipients.is_empty() {
            if self.pending_outbound.len() < MAX_PENDING_OUTBOUND {
                self.pending_outbound.push_back(QueuedOutbound::Json {
                    json: inner_json.to_string(),
                    target: None,
                });
            }
            return;
        }
        if self.limits.cover_traffic.enabled
            && self.limits.cover_traffic.suppress_when_active
            && !self.limits.cover_traffic.shape_real_traffic
        {
            self.push_chaff_deadline(now_ms, rng);
        }
        let max_relay = relay_slice_size(self.limits.max_frame_bytes);
        let max_dc = dc_slice_size();
        let any_relay = recipients.iter().any(|(_, dc)| !dc);
        let any_dc = recipients.iter().any(|(_, dc)| *dc);

        // Single-seal fast path when payload fits unchunked on both relay and data channel.
        if inner_json.len() <= max_relay.min(max_dc) {
            if let Ok(env) = self.outbound_skey.seal_data_json(
                &self.cfg,
                &self.room_id,
                &self.self_peer_id,
                inner_json,
            ) {
                let wire = env.to_json_string();
                for (peer_id, dc_open) in &recipients {
                    if *dc_open {
                        cmds.push(RoomCommand::SendDcText {
                            to: peer_id.clone(),
                            text: wire.clone(),
                        });
                    } else {
                        cmds.push(RoomCommand::SendWsSignal {
                            to: peer_id.clone(),
                            payload: wire.clone(),
                        });
                    }
                }
            }
            return;
        }

        if any_relay {
            let chunks = if inner_json.len() > max_relay {
                Some(split_into_chunks(
                    ChunkEncoding::Json,
                    inner_json.as_bytes(),
                    max_relay,
                ))
            } else {
                None
            };
            let frames: Vec<String> = match chunks {
                Some(cs) => cs
                    .into_iter()
                    .filter_map(|c| serde_json::to_string(&c).ok())
                    .collect(),
                None => vec![inner_json.to_string()],
            };
            for f in frames {
                if let Ok(env) = self.outbound_skey.seal_data_json(
                    &self.cfg,
                    &self.room_id,
                    &self.self_peer_id,
                    &f,
                ) {
                    let wire = env.to_json_string();
                    for (peer_id, dc_open) in &recipients {
                        if !dc_open {
                            cmds.push(RoomCommand::SendWsSignal {
                                to: peer_id.clone(),
                                payload: wire.clone(),
                            });
                        }
                    }
                }
            }
        }
        if any_dc {
            let chunks = if inner_json.len() > max_dc {
                Some(split_into_chunks(
                    ChunkEncoding::Json,
                    inner_json.as_bytes(),
                    max_dc,
                ))
            } else {
                None
            };
            let frames: Vec<String> = match chunks {
                Some(cs) => cs
                    .into_iter()
                    .filter_map(|c| serde_json::to_string(&c).ok())
                    .collect(),
                None => vec![inner_json.to_string()],
            };
            for f in frames {
                if let Ok(env) = self.outbound_skey.seal_data_json(
                    &self.cfg,
                    &self.room_id,
                    &self.self_peer_id,
                    &f,
                ) {
                    let wire = env.to_json_string();
                    for (peer_id, dc_open) in &recipients {
                        if *dc_open {
                            cmds.push(RoomCommand::SendDcText {
                                to: peer_id.clone(),
                                text: wire.clone(),
                            });
                        }
                    }
                }
            }
        }
    }

    fn flush_data_binary(
        &mut self,
        data: &[u8],
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        self.ensure_skey_for_send(now_ms, rng, cmds);
        let recipients = self.ready_data_recipients();
        if recipients.is_empty() {
            if self.pending_outbound.len() < MAX_PENDING_OUTBOUND {
                self.pending_outbound.push_back(QueuedOutbound::Binary {
                    data: data.to_vec(),
                    target: None,
                });
            }
            return;
        }
        if self.limits.cover_traffic.enabled
            && self.limits.cover_traffic.suppress_when_active
            && !self.limits.cover_traffic.shape_real_traffic
        {
            self.push_chaff_deadline(now_ms, rng);
        }
        let any_dc = recipients.iter().any(|(_, dc)| *dc);
        let any_relay = recipients.iter().any(|(_, dc)| !dc);

        if any_dc {
            if data.len() <= MAX_BINARY_DC_PAYLOAD {
                if let Ok(frame) = self.outbound_skey.seal_data_binary(
                    &self.cfg,
                    &self.room_id,
                    &self.self_peer_id,
                    data,
                ) {
                    for (peer_id, dc_open) in &recipients {
                        if *dc_open {
                            cmds.push(RoomCommand::SendDcBinary {
                                to: peer_id.clone(),
                                data: frame.clone(),
                            });
                        }
                    }
                }
            } else {
                let chunks = split_into_chunks(ChunkEncoding::Bin, data, dc_slice_size());
                for c in chunks {
                    if let Ok(cj) = serde_json::to_string(&c) {
                        if let Ok(env) = self.outbound_skey.seal_data_json(
                            &self.cfg,
                            &self.room_id,
                            &self.self_peer_id,
                            &cj,
                        ) {
                            let wire = env.to_json_string();
                            for (peer_id, dc_open) in &recipients {
                                if *dc_open {
                                    cmds.push(RoomCommand::SendDcText {
                                        to: peer_id.clone(),
                                        text: wire.clone(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        if any_relay {
            let max_relay = relay_slice_size(self.limits.max_frame_bytes);
            if data.len() <= max_relay {
                let inner = json!({ "kind": "bin", "d": STANDARD.encode(data) }).to_string();
                if let Ok(env) = self.outbound_skey.seal_data_json(
                    &self.cfg,
                    &self.room_id,
                    &self.self_peer_id,
                    &inner,
                ) {
                    let wire = env.to_json_string();
                    for (peer_id, dc_open) in &recipients {
                        if !dc_open {
                            cmds.push(RoomCommand::SendWsSignal {
                                to: peer_id.clone(),
                                payload: wire.clone(),
                            });
                        }
                    }
                }
            } else {
                let chunks = split_into_chunks(ChunkEncoding::Bin, data, max_relay);
                for c in chunks {
                    if let Ok(cj) = serde_json::to_string(&c) {
                        if let Ok(env) = self.outbound_skey.seal_data_json(
                            &self.cfg,
                            &self.room_id,
                            &self.self_peer_id,
                            &cj,
                        ) {
                            let wire = env.to_json_string();
                            for (peer_id, dc_open) in &recipients {
                                if !dc_open {
                                    cmds.push(RoomCommand::SendWsSignal {
                                        to: peer_id.clone(),
                                        payload: wire.clone(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn push_chaff_deadline(&mut self, now_ms: u64, rng: &mut dyn EntropySource) {
        let candidate = now_ms.saturating_add(sample_chaff_delay(&self.limits.cover_traffic, rng));
        let existing = self.next_chaff_at_ms.unwrap_or(0);
        self.next_chaff_at_ms = Some(existing.max(candidate).max(self.chaff_not_before_ms));
    }

    fn enqueue_shaped(&mut self, item: QueuedOutbound, cmds: &mut Vec<RoomCommand>) {
        let len = match item {
            QueuedOutbound::Json { ref json, .. } => json.len(),
            QueuedOutbound::Binary { ref data, .. } => data.len(),
        };
        if self.pending_shaped_outbound.len() >= MAX_PENDING_OUTBOUND
            || self.pending_shaped_bytes.saturating_add(len) > self.limits.max_assembly_bytes
        {
            cmds.push(RoomCommand::EmitAssemblyDropped {
                from: self.self_peer_id.clone(),
                id: "shaped-queue".to_string(),
                reason: DropReason::ByteLimitExceeded,
            });
            return;
        }
        self.pending_shaped_bytes = self.pending_shaped_bytes.saturating_add(len);
        self.pending_shaped_outbound.push_back(item);
    }

    fn emit_shaped_slot(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> usize {
        if !self.check_self_delegation(now_ms, cmds) {
            return 0;
        }
        if !self.peers.values().any(|p| p.verified && p.rk.is_some()) {
            return 0;
        }
        self.ensure_skey_for_send(now_ms, rng, cmds);
        let recipients = self.ready_data_recipients();
        if recipients.is_empty() {
            return 0;
        }
        while let Some(chunk) = self.pending_shaped_chunks.pop_front() {
            if let Some(ref direct_to) = chunk.direct_to {
                if self.peer_delegation_invalid(direct_to, now_ms)
                    || !self
                        .peers
                        .get(direct_to)
                        .is_some_and(|p| p.verified && p.rk.is_some())
                {
                    let dropped_id = chunk.id;
                    self.pending_shaped_chunks
                        .retain(|other| other.id != dropped_id);
                    cmds.push(RoomCommand::EmitAssemblyDropped {
                        from: self.self_peer_id.clone(),
                        id: dropped_id,
                        reason: DropReason::Expired,
                    });
                    continue;
                }
                if let Some(sent) =
                    self.seal_and_send_direct_json(direct_to, &chunk.json, now_ms, rng, cmds)
                {
                    let others: Vec<(String, bool)> = recipients
                        .iter()
                        .filter(|(id, _)| id != direct_to)
                        .cloned()
                        .collect();
                    if !others.is_empty() {
                        if let Some(bucket) = crate::padding::padded_length(64 + chunk.json.len()) {
                            let chaff = build_chaff_inner_json(bucket);
                            return sent.max(self.seal_and_fanout_json(&chaff, &others, cmds));
                        }
                    }
                    return sent;
                }
                continue;
            }
            let active: Vec<(String, bool)> = recipients
                .iter()
                .filter(|(id, _)| chunk.targets.iter().any(|t| t == id))
                .cloned()
                .collect();
            if active.is_empty() {
                let dropped_id = chunk.id;
                self.pending_shaped_chunks
                    .retain(|other| other.id != dropped_id);
                cmds.push(RoomCommand::EmitAssemblyDropped {
                    from: self.self_peer_id.clone(),
                    id: dropped_id,
                    reason: DropReason::Expired,
                });
                continue;
            }
            return self.seal_and_fanout_json(&chunk.json, &active, cmds);
        }
        while let Some(item) = self.pending_shaped_outbound.pop_front() {
            let len = match item {
                QueuedOutbound::Json { ref json, .. } => json.len(),
                QueuedOutbound::Binary { ref data, .. } => data.len(),
            };
            self.pending_shaped_bytes = self.pending_shaped_bytes.saturating_sub(len);
            if let Some(sent) = self.emit_one_shaped_item(item, &recipients, now_ms, rng, cmds) {
                return sent;
            }
        }
        self.emit_chaff_frame(now_ms, rng, cmds)
    }

    fn shaped_chunks_finishable(
        &self,
        chunk_count: usize,
        est_chunk_wire_bytes: usize,
        recipient_count: usize,
    ) -> bool {
        if chunk_count as u64 > crate::chunking::MAX_CHUNK_COUNT as u64 {
            return false;
        }
        let ct = &self.limits.cover_traffic;
        let worst_interval_ms = match ct.schedule {
            CoverSchedule::Steady => ct
                .interval_ms
                .saturating_add(ct.jitter_ms)
                .min(MAX_COVER_INTERVAL_MS),
            CoverSchedule::Poisson => ct.interval_ms.saturating_mul(2).min(MAX_COVER_INTERVAL_MS),
        };
        let rate_floor_ms = ((est_chunk_wire_bytes as u64)
            .saturating_mul(recipient_count as u64)
            .saturating_mul(1000))
            / (ct.max_bytes_per_sec as u64);
        let per_slot_ms = worst_interval_ms.max(rate_floor_ms);
        (chunk_count.saturating_sub(1) as u64).saturating_mul(per_slot_ms)
            < self.limits.max_assembly_age_ms
    }

    fn seal_and_send_direct_json(
        &mut self,
        to: &str,
        inner_json: &str,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> Option<usize> {
        self.ensure_dskey_for_peer(to, now_ms, rng, cmds).ok()?;
        let dc_open = self.peers.get(to)?.dc_open;
        let cfg = self.cfg.clone();
        let room_id = self.room_id.clone();
        let from = self.self_peer_id.clone();
        let dsk = self.peers.get_mut(to)?.outbound_dskey.as_mut()?;
        let env = dsk
            .seal_direct_json(&cfg, &room_id, &from, to, inner_json)
            .ok()?;
        let wire = env.to_json_string();
        let wire_len = wire.len();
        if dc_open {
            cmds.push(RoomCommand::SendDcText {
                to: to.to_string(),
                text: wire,
            });
            Some(wire_len)
        } else {
            cmds.push(RoomCommand::SendWsSignal {
                to: to.to_string(),
                payload: wire,
            });
            Some(wire_len.saturating_add(64))
        }
    }

    fn emit_one_shaped_item(
        &mut self,
        item: QueuedOutbound,
        recipients: &[(String, bool)],
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> Option<usize> {
        let common_slice = relay_slice_size(self.limits.max_frame_bytes).min(dc_slice_size());
        let (target_opt, is_bin, payload_bytes) = match item {
            QueuedOutbound::Json { json, target } => (target, false, json.into_bytes()),
            QueuedOutbound::Binary { data, target } => (target, true, data),
        };
        if let Some(direct_to) = target_opt {
            if self.peer_delegation_invalid(&direct_to, now_ms)
                || !self
                    .peers
                    .get(&direct_to)
                    .is_some_and(|p| p.verified && p.rk.is_some())
            {
                return None;
            }
            let dc_open = self.peers.get(&direct_to)?.dc_open;
            let est_wire_bytes = if dc_open { 16_436 } else { 16_500 };
            if payload_bytes.len() <= common_slice {
                let inner_str = if is_bin {
                    json!({ "kind": "bin", "d": STANDARD.encode(&payload_bytes) }).to_string()
                } else {
                    String::from_utf8(payload_bytes).ok()?
                };
                if let Some(sent) = self.seal_and_send_direct_json(
                    &direct_to, &inner_str, now_ms, rng, cmds,
                ) {
                    let others: Vec<(String, bool)> = recipients
                        .iter()
                        .filter(|(id, _)| id != &direct_to)
                        .cloned()
                        .collect();
                    if !others.is_empty() {
                        if let Some(bucket) = crate::padding::padded_length(64 + inner_str.len()) {
                            let chaff = build_chaff_inner_json(bucket);
                            return Some(sent.max(self.seal_and_fanout_json(&chaff, &others, cmds)));
                        }
                    }
                    return Some(sent);
                }
                return None;
            }
            let enc = if is_bin {
                ChunkEncoding::Bin
            } else {
                ChunkEncoding::Json
            };
            let chunks = split_into_chunks(enc, &payload_bytes, common_slice);
            if !self.shaped_chunks_finishable(chunks.len(), est_wire_bytes, 1) {
                let cid = chunks.first().map(|c| c.id.clone()).unwrap_or_default();
                cmds.push(RoomCommand::EmitAssemblyDropped {
                    from: self.self_peer_id.clone(),
                    id: cid,
                    reason: DropReason::Expired,
                });
                return None;
            }
            for c in chunks.into_iter().rev() {
                if let Ok(cj) = serde_json::to_string(&c) {
                    self.pending_shaped_chunks.push_front(PrechunkedItem {
                        id: c.id,
                        json: cj,
                        targets: vec![direct_to.clone()],
                        direct_to: Some(direct_to.clone()),
                    });
                }
            }
            let first = self.pending_shaped_chunks.pop_front()?;
            if let Some(sent) =
                self.seal_and_send_direct_json(&direct_to, &first.json, now_ms, rng, cmds)
            {
                let others: Vec<(String, bool)> = recipients
                    .iter()
                    .filter(|(id, _)| id != &direct_to)
                    .cloned()
                    .collect();
                if !others.is_empty() {
                    if let Some(bucket) = crate::padding::padded_length(64 + first.json.len()) {
                        let chaff = build_chaff_inner_json(bucket);
                        return Some(sent.max(self.seal_and_fanout_json(&chaff, &others, cmds)));
                    }
                }
                return Some(sent);
            }
            return None;
        }

        let targets: Vec<String> = recipients.iter().map(|(id, _)| id.clone()).collect();
        let any_relay = recipients.iter().any(|(_, dc)| !dc);
        let est_wire_bytes = if any_relay { 16_500 } else { 16_436 };
        if !is_bin {
            let inner_json = String::from_utf8(payload_bytes).ok()?;
            if inner_json.len() > common_slice {
                let chunks =
                    split_into_chunks(ChunkEncoding::Json, inner_json.as_bytes(), common_slice);
                if !self.shaped_chunks_finishable(chunks.len(), est_wire_bytes, recipients.len()) {
                    let cid = chunks.first().map(|c| c.id.clone()).unwrap_or_default();
                    cmds.push(RoomCommand::EmitAssemblyDropped {
                        from: self.self_peer_id.clone(),
                        id: cid,
                        reason: DropReason::Expired,
                    });
                    return None;
                }
                for c in chunks.into_iter().rev() {
                    if let Ok(cj) = serde_json::to_string(&c) {
                        self.pending_shaped_chunks.push_front(PrechunkedItem {
                            id: c.id,
                            json: cj,
                            targets: targets.clone(),
                            direct_to: None,
                        });
                    }
                }
                let first = self.pending_shaped_chunks.pop_front()?;
                return Some(self.seal_and_fanout_json(&first.json, recipients, cmds));
            }
            return Some(self.seal_and_fanout_json(&inner_json, recipients, cmds));
        }
        // Always emit shaped binary as base64 JSON envelopes so DC record sizes match chaff.
        if payload_bytes.len() <= common_slice {
            let inner = json!({ "kind": "bin", "d": STANDARD.encode(&payload_bytes) }).to_string();
            return Some(self.seal_and_fanout_json(&inner, recipients, cmds));
        }
        let chunks = split_into_chunks(ChunkEncoding::Bin, &payload_bytes, common_slice);
        if !self.shaped_chunks_finishable(chunks.len(), est_wire_bytes, recipients.len()) {
            let cid = chunks.first().map(|c| c.id.clone()).unwrap_or_default();
            cmds.push(RoomCommand::EmitAssemblyDropped {
                from: self.self_peer_id.clone(),
                id: cid,
                reason: DropReason::Expired,
            });
            return None;
        }
        for c in chunks.into_iter().rev() {
            if let Ok(cj) = serde_json::to_string(&c) {
                self.pending_shaped_chunks.push_front(PrechunkedItem {
                    id: c.id,
                    json: cj,
                    targets: targets.clone(),
                    direct_to: None,
                });
            }
        }
        let first = self.pending_shaped_chunks.pop_front()?;
        Some(self.seal_and_fanout_json(&first.json, recipients, cmds))
    }

    fn seal_and_fanout_json(
        &mut self,
        inner_json: &str,
        recipients: &[(String, bool)],
        cmds: &mut Vec<RoomCommand>,
    ) -> usize {
        let Ok(env) = self.outbound_skey.seal_data_json(
            &self.cfg,
            &self.room_id,
            &self.self_peer_id,
            inner_json,
        ) else {
            return 0;
        };
        let wire = env.to_json_string();
        let mut total_wire_bytes = 0usize;
        for (peer_id, dc_open) in recipients {
            if *dc_open {
                total_wire_bytes = total_wire_bytes.saturating_add(wire.len());
                cmds.push(RoomCommand::SendDcText {
                    to: peer_id.clone(),
                    text: wire.clone(),
                });
            } else {
                total_wire_bytes = total_wire_bytes.saturating_add(wire.len().saturating_add(64));
                cmds.push(RoomCommand::SendWsSignal {
                    to: peer_id.clone(),
                    payload: wire.clone(),
                });
            }
        }
        total_wire_bytes
    }

    fn emit_chaff_frame(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> usize {
        if !self.check_self_delegation(now_ms, cmds) {
            return 0;
        }
        if !self.peers.values().any(|p| p.verified && p.rk.is_some()) {
            return 0;
        }
        self.ensure_skey_for_send(now_ms, rng, cmds);
        let recipients = self.ready_data_recipients();
        if recipients.is_empty() {
            return 0;
        }
        let any_dc = recipients.iter().any(|(_, dc)| *dc);
        let min_b = self.limits.cover_traffic.min_pad_bytes;
        let max_b = if any_dc {
            self.limits.cover_traffic.max_pad_bytes.min(MAX_DC_CHAFF_BUCKET)
        } else {
            self.limits.cover_traffic.max_pad_bytes
        };
        let mut eligible = [0usize; 8];
        let mut count = 0usize;
        for &b in &CHAFF_BUCKETS {
            if b >= min_b && b <= max_b {
                eligible[count] = b;
                count += 1;
            }
        }
        let target_bucket = if count == 0 {
            CHAFF_BUCKETS
                .iter()
                .copied()
                .filter(|&b| b <= max_b)
                .max()
                .unwrap_or(CHAFF_BUCKETS[0])
        } else {
            let pick = sample_uniform_u64(rng, count as u64) as usize;
            eligible[pick]
        };
        let inner_json = build_chaff_inner_json(target_bucket);
        self.seal_and_fanout_json(&inner_json, &recipients, cmds)
    }

    fn drain_pending_outbound(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        if !self.check_self_delegation(now_ms, cmds) {
            return;
        }
        if self.ready_data_recipients().is_empty() {
            return;
        }
        let queued: Vec<QueuedOutbound> = self.pending_outbound.drain(..).collect();
        for item in queued {
            match item {
                QueuedOutbound::Json { json, target: None } => {
                    self.flush_data_json(&json, now_ms, rng, cmds)
                }
                QueuedOutbound::Binary { data, target: None } => {
                    self.flush_data_binary(&data, now_ms, rng, cmds)
                }
                QueuedOutbound::Json {
                    json,
                    target: Some(to),
                } => {
                    let _ = self.flush_direct_json(&to, &json, now_ms, rng, cmds);
                }
                QueuedOutbound::Binary {
                    data,
                    target: Some(to),
                } => {
                    let _ = self.flush_direct_binary(&to, &data, now_ms, rng, cmds);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_inner_data(
        &mut self,
        from: &str,
        inner_bytes: &[u8],
        from_dc: bool,
        is_direct: bool,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        if !check_json_depth(inner_bytes, self.limits.max_json_depth) {
            return;
        }
        let Ok(val) = serde_json::from_slice::<Value>(inner_bytes) else {
            return;
        };
        let Some(kind) = val.get("kind").and_then(Value::as_str) else {
            return;
        };
        match kind {
            "msg" => {
                if let Some(payload) = val.get("payload").cloned() {
                    cmds.push(RoomCommand::EmitMessage {
                        from: from.to_string(),
                        payload,
                    });
                }
            }
            "bin" => {
                if let Some(d) = val.get("d").and_then(Value::as_str) {
                    if let Ok(bytes) = STANDARD.decode(d) {
                        cmds.push(RoomCommand::EmitBinary {
                            from: from.to_string(),
                            data: bytes,
                        });
                    }
                }
            }
            "chunk" => {
                let Ok(chunk) = serde_json::from_value::<ChunkMessage>(val) else {
                    return;
                };
                let Some(peer) = self.peers.get_mut(from) else {
                    return;
                };
                let res = if is_direct {
                    peer.direct_reassembler.push(now_ms, &chunk)
                } else {
                    peer.reassembler.push(now_ms, &chunk)
                };
                match res {
                    ChunkResult::Pending | ChunkResult::DuplicateIgnored => {}
                    ChunkResult::Dropped { id, reason } => {
                        cmds.push(RoomCommand::EmitAssemblyDropped {
                            from: from.to_string(),
                            id,
                            reason,
                        });
                    }
                    ChunkResult::Complete { enc, payload, .. } => match enc {
                        ChunkEncoding::Bin => cmds.push(RoomCommand::EmitBinary {
                            from: from.to_string(),
                            data: payload,
                        }),
                        ChunkEncoding::Json => {
                            if check_json_depth(&payload, self.limits.max_json_depth) {
                                if let Ok(v) = serde_json::from_slice::<Value>(&payload) {
                                    match v.get("kind").and_then(Value::as_str) {
                                        Some("msg") => {
                                            if let Some(p) = v.get("payload").cloned() {
                                                cmds.push(RoomCommand::EmitMessage {
                                                    from: from.to_string(),
                                                    payload: p,
                                                });
                                            }
                                        }
                                        Some("revoke") => {
                                            if let Some(t) = v
                                                .get("tombstone")
                                                .and_then(RevocationTombstone::from_value)
                                            {
                                                let _ = self.apply_revocation(t, true, now_ms, rng, cmds);
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    },
                }
            }
            "revoke" => {
                if let Some(t) = val
                    .get("tombstone")
                    .and_then(RevocationTombstone::from_value)
                {
                    let _ = self.apply_revocation(t, true, now_ms, rng, cmds);
                }
            }
            "chaff" => {}
            "ping" if from_dc => {}
            _ => {}
        }
    }

    pub fn handle_input(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        input: RoomInput,
    ) -> Vec<RoomCommand> {
        let mut cmds = self.drain_pending_commands();
        match input {
            RoomInput::RosterUpdate { peers } => {
                let live: BTreeSet<String> = peers
                    .into_iter()
                    .filter(|p| is_valid_peer_id(p) && p != &self.self_peer_id)
                    .collect();

                let departed: Vec<String> = self
                    .peers
                    .keys()
                    .filter(|id| !live.contains(*id))
                    .cloned()
                    .collect();
                let mut verified_left = false;
                for id in departed {
                    if let Some(p) = self.peers.remove(&id) {
                        if p.dc_created_relay_only.is_some() || p.dc_open {
                            cmds.push(RoomCommand::ClosePeerConnection {
                                peer_id: id.clone(),
                            });
                        }
                        if p.verified {
                            verified_left = true;
                            cmds.push(RoomCommand::EmitPeerLeft {
                                peer_id: id.clone(),
                            });
                        }
                        self.record_departed_floor(id.clone(), p);
                    }
                    self.unverified_order.retain(|u| u != &id);
                }

                let mut added = 0usize;
                for id in live {
                    if self.peers.contains_key(&id) {
                        continue;
                    }
                    if added >= MAX_NEW_PEERS_PER_ROSTER_UPDATE
                        || self.unverified_order.len() >= self.limits.max_unverified_peers
                    {
                        break;
                    }
                    added += 1;
                    let floor = self.departed_peers.remove(&id);
                    if floor.is_some() {
                        self.departed_order.retain(|x| x != &id);
                    }
                    let (
                        control_replay,
                        min_skey_gen,
                        retired_skey_epochs,
                        min_dskey_gen,
                        retired_dskey_epochs,
                        expected_identity,
                    ) = match floor {
                        Some(f) => (
                            f.control_replay,
                            f.last_skey_gen,
                            f.retired_skey_epochs,
                            f.last_dskey_gen,
                            f.retired_dskey_epochs,
                            f.prior_identity,
                        ),
                        None => (
                            ReplayWindow::new(),
                            0,
                            VecDeque::new(),
                            0,
                            VecDeque::new(),
                            None,
                        ),
                    };
                    self.unverified_order.push_back(id.clone());
                    self.peers.insert(
                        id.clone(),
                        PeerState {
                            first_seen_ms: now_ms,
                            verified: false,
                            rk: None,
                            identity: None,
                            expected_identity,
                            delegation: None,
                            delegation_cert_hash: None,
                            identity_keys: None,
                            peer_public_keys: None,
                            control_replay,
                            inbound_skey: None,
                            min_skey_gen,
                            retired_skey_epochs,
                            outbound_dskey: None,
                            dskey_sent_epoch: None,
                            inbound_dskey: None,
                            min_dskey_gen,
                            retired_dskey_epochs,
                            pending_inbound: VecDeque::new(),
                            pending_inbound_bytes: 0,
                            pending_direct_inbound: VecDeque::new(),
                            pending_direct_inbound_bytes: 0,
                            skey_sent_epoch: None,
                            pending_media_purge: false,
                            reassembler: ChunkReassembler::new(
                                self.limits.max_concurrent_assemblies,
                                self.limits.max_assembly_bytes,
                                self.limits.max_assembly_age_ms,
                            ),
                            direct_reassembler: ChunkReassembler::new(
                                self.limits.max_concurrent_assemblies,
                                self.limits.max_assembly_bytes,
                                self.limits.max_assembly_age_ms,
                            ),
                            dc_open: false,
                            dc_created_relay_only: None,
                            pc_answered_offer: false,
                            trusted_direct: false,
                            direct_trust_resolved: false,
                            rtc_neg_id: 0,
                            dropped_offer_neg_id: 0,
                            dc_negotiation_started_ms: None,
                            restart_attempt: 0,
                            next_retry_at_ms: None,
                            last_restart_ask_ms: None,
                            last_fast_restart_ms: None,
                        },
                    );
                    let hello = self.build_hello_json();
                    if let Some(cmd) = self.seal_control_to(&id, &hello) {
                        cmds.push(cmd);
                    }
                }

                if verified_left {
                    self.rotate_skey_with_reason(now_ms, rng, true, &mut cmds);
                }
            }

            RoomInput::WsSignal { from, payload } => {
                if !is_valid_peer_id(&from) || from == self.self_peer_id {
                    return cmds;
                }
                if !self.peers.contains_key(&from) {
                    return cmds;
                }
                let Some(env) = JsonEnvelope::from_json_str(&payload) else {
                    return cmds;
                };

                // Try control path (K_sig(from)) first.
                let k_sig = match derive_sig_key(&self.secret, &self.cfg, &from) {
                    Ok(k) => k,
                    Err(_) => return cmds,
                };
                let ctrl_val = {
                    let peer = self.peers.get_mut(&from).expect("exists");
                    open_control(
                        &self.cfg,
                        &self.room_id,
                        &from,
                        &self.self_peer_id,
                        &k_sig,
                        &env,
                        &mut peer.control_replay,
                        self.limits.max_json_depth,
                    )
                };
                if let Some(val) = ctrl_val {
                    let Some(was_verified) = self.peers.get(&from).map(|p| p.verified) else {
                        return cmds;
                    };
                    let kind = val.get("kind").and_then(Value::as_str).unwrap_or("");
                    match kind {
                        "hello" => {
                            if was_verified {
                                return cmds;
                            }
                            let Some(rk): Option<[u8; XWING_PUB_LEN]> = val
                                .get("rk")
                                .and_then(Value::as_str)
                                .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
                                .and_then(|v| v.try_into().ok())
                            else {
                                return cmds;
                            };
                            let (id_keys, id_fp, del_info, del_cert_hash, pub_keys) = match val.get("id") {
                                Some(v) if !v.is_null() => {
                                    let Ok(a) =
                                        serde_json::from_value::<IdentityAssertion>(v.clone())
                                    else {
                                        return cmds;
                                    };
                                    let Some((ed_pub, mldsa_pub, fp, del)) =
                                        verify_identity_assertion_at(
                                            &self.cfg,
                                            &self.room_id,
                                            &from,
                                            &rk,
                                            &a,
                                            Some(now_ms / 1000),
                                            Some(&self.revocations),
                                        )
                                    else {
                                        return cmds;
                                    };
                                    if del.as_ref().is_some_and(|d| {
                                        self.is_overflow_revoked(d)
                                            || !self.revocations.can_record_revocation(&d.root.hex)
                                    }) {
                                        return cmds;
                                    }
                                    let ch = match a.delegation.as_ref() {
                                        Some(cert) => delegation_cert_hash(&self.cfg, cert),
                                        None => None,
                                    };
                                    let pk = PeerPublicKeys {
                                        ed_pub: a.ed_pub.clone(),
                                        mldsa_pub: a.mldsa_pub.clone(),
                                        root_ed_pub: a
                                            .delegation
                                            .as_ref()
                                            .map(|c| c.root_ed_pub.clone()),
                                        root_mldsa_pub: a
                                            .delegation
                                            .as_ref()
                                            .map(|c| c.root_mldsa_pub.clone()),
                                    };
                                    (Some((ed_pub, mldsa_pub)), Some(fp), del, ch, Some(pk))
                                }
                                _ => (None, None, None, None, None),
                            };
                            let Some(peer_expected) =
                                self.peers.get(&from).map(|p| p.expected_identity.clone())
                            else {
                                return cmds;
                            };
                            if let Some(ref expected) = peer_expected {
                                if id_fp.as_ref() != Some(expected) {
                                    return cmds;
                                }
                            }
                            let victim_id = if self.peers.values().filter(|p| p.verified).count()
                                >= MAX_VERIFIED_PEERS
                            {
                                let trusted_newcomer = id_fp.as_ref().is_some_and(|fp| {
                                    self.revocations.is_pinned_or_local(&fp.hex)
                                        || peer_expected.as_ref() == Some(fp)
                                });
                                if !trusted_newcomer {
                                    return cmds;
                                }
                                let victim = self
                                    .peers
                                    .iter()
                                    .filter(|(pid, p)| {
                                        pid.as_str() != from.as_str()
                                            && p.verified
                                            && p.identity.is_none()
                                    })
                                    .min_by_key(|(_, p)| (p.dc_open, p.first_seen_ms))
                                    .map(|(pid, _)| pid.clone())
                                    .or_else(|| {
                                        self.peers
                                            .iter()
                                            .filter(|(pid, p)| {
                                                pid.as_str() != from.as_str()
                                                    && p.verified
                                                    && !p.identity.as_ref().is_some_and(|fp| {
                                                        self.revocations
                                                            .is_pinned_or_local(&fp.hex)
                                                    })
                                                    && p.expected_identity.is_none()
                                            })
                                            .min_by_key(|(_, p)| (p.dc_open, p.first_seen_ms))
                                            .map(|(pid, _)| pid.clone())
                                    });
                                if victim.is_none() {
                                    return cmds;
                                }
                                victim
                            } else {
                                None
                            };
                            if let Some(ref fp) = id_fp {
                                let mut active = self.active_peer_roots();
                                active.insert(fp.hex.clone());
                                if !matches!(
                                    self.revocations.observe_root_protecting(&fp.hex, &active),
                                    Ok(true)
                                ) {
                                    return cmds;
                                }
                            }
                            if let Some(vid) = victim_id {
                                if let Some(vp) = self.peers.remove(&vid) {
                                    if vp.dc_created_relay_only.is_some() || vp.dc_open {
                                        cmds.push(RoomCommand::ClosePeerConnection {
                                            peer_id: vid.clone(),
                                        });
                                    }
                                    cmds.push(RoomCommand::EmitPeerLeft {
                                        peer_id: vid.clone(),
                                    });
                                    self.record_departed_floor(vid.clone(), vp);
                                }
                                self.unverified_order.retain(|u| u != &vid);
                                self.rotate_skey_with_reason(now_ms, rng, true, &mut cmds);
                            }
                            let Some(peer) = self.peers.get_mut(&from) else {
                                return cmds;
                            };
                            peer.verified = true;
                            peer.rk = Some(rk);
                            peer.identity_keys = id_keys;
                            peer.peer_public_keys = pub_keys;
                            peer.identity = id_fp.clone();
                            peer.delegation = del_info.clone();
                            peer.delegation_cert_hash = del_cert_hash;
                            self.unverified_order.retain(|u| u != &from);
                            cmds.push(RoomCommand::EmitPeerVerified {
                                peer_id: from.clone(),
                                identity: id_fp,
                                delegation: del_info,
                            });
                            if self.media_key_exported
                                || (self.media_enabled && self.outbound_skey.counter() > 0)
                            {
                                self.rotate_skey_with_reason(now_ms, rng, false, &mut cmds);
                            } else if let Some(cmd) = self.send_skey_to(&from, now_ms, rng) {
                                cmds.push(cmd);
                            }
                            if self.limits.cover_traffic.enabled
                                && self.limits.cover_traffic.shape_real_traffic
                            {
                                let _ = self.ensure_dskey_for_peer(&from, now_ms, rng, &mut cmds);
                            }
                            if self.ip_privacy != IpPrivacy::TrustedDirect
                                || self
                                    .peers
                                    .get(&from)
                                    .is_some_and(|p| p.direct_trust_resolved)
                            {
                                self.maybe_initiate_webrtc(&from, now_ms, &mut cmds);
                            }
                            self.drain_pending_outbound(now_ms, rng, &mut cmds);
                        }
                        "skey" => {
                            if !was_verified {
                                return cmds;
                            }
                            let Ok(skey_msg) = serde_json::from_value::<SkeyMessage>(val) else {
                                return cmds;
                            };
                            let Some(p) = self.peers.get(&from) else {
                                return cmds;
                            };
                            let (min_gen, retired_epochs, id_keys, del_invalid) = {
                                let invalid = p.delegation.as_ref().is_some_and(|d| {
                                    (now_ms / 1000) >= d.expires_at
                                        || self.revocations.is_delegation_revoked(d)
                                });
                                (
                                    p.min_skey_gen,
                                    p.retired_skey_epochs.clone(),
                                    p.identity_keys,
                                    invalid,
                                )
                            };
                            if del_invalid || skey_msg.gen <= min_gen {
                                return cmds;
                            }
                            if let Some(incoming) = unwrap_skey(
                                &self.cfg,
                                &self.room_id,
                                &from,
                                &self.self_peer_id,
                                &self.ephemeral_kem,
                                &skey_msg,
                            ) {
                                if retired_epochs.contains(&incoming.epoch()) {
                                    return cmds;
                                }
                                let spk = incoming_spk(&skey_msg);
                                let Some(spk) = spk else {
                                    return cmds;
                                };
                                match (id_keys, &skey_msg.id_sig) {
                                    (Some((ed_pub, mldsa_pub)), Some(sig)) => {
                                        if !verify_skey_identity_sig(
                                            &self.cfg,
                                            &self.room_id,
                                            &from,
                                            &incoming.epoch(),
                                            skey_msg.gen,
                                            skey_msg.counter,
                                            &spk,
                                            &ed_pub,
                                            &mldsa_pub,
                                            sig,
                                        ) {
                                            return cmds;
                                        }
                                    }
                                    (None, None) => {}
                                    _ => return cmds,
                                }
                                let (installed_epoch, purge_prior, pending) = {
                                    let peer = self.peers.get_mut(&from).expect("exists");
                                    let has_media = incoming.media_secret().is_some();
                                    let ep = incoming.epoch();
                                    let installed = match peer.inbound_skey {
                                        Some(ref mut existing) => existing.install_update(incoming),
                                        None => {
                                            peer.inbound_skey = Some(incoming.with_retired_epochs(
                                                peer.retired_skey_epochs.clone(),
                                            ));
                                            true
                                        }
                                    };
                                    if !installed {
                                        return cmds;
                                    }
                                    peer.min_skey_gen = skey_msg.gen;
                                    peer.pending_inbound_bytes = 0;
                                    let purge = if has_media {
                                        skey_msg.purge_prior
                                            || std::mem::take(&mut peer.pending_media_purge)
                                    } else {
                                        peer.pending_media_purge |= skey_msg.purge_prior;
                                        false
                                    };
                                    (
                                        if has_media { Some(ep) } else { None },
                                        purge,
                                        std::mem::take(&mut peer.pending_inbound),
                                    )
                                };
                                if self.media_enabled {
                                    if let Some(ep) = installed_epoch {
                                        cmds.push(RoomCommand::EmitMediaEpochChanged {
                                            peer_id: from.clone(),
                                            epoch: STANDARD.encode(ep),
                                            gen: skey_msg.gen,
                                            purge_prior,
                                        });
                                    }
                                }
                                for item in pending {
                                    match item {
                                        PendingInboundData::Json { env, from_dc } => {
                                            let inner_opt =
                                                self.peers.get_mut(&from).and_then(|p| {
                                                    p.inbound_skey.as_mut().and_then(|sk| {
                                                        sk.open_data_json(
                                                            &self.cfg,
                                                            &self.room_id,
                                                            &from,
                                                            &env,
                                                        )
                                                    })
                                                });
                                            if let Some(inner) = inner_opt {
                                                self.handle_inner_data(
                                                    &from, &inner, from_dc, false, now_ms, rng,
                                                    &mut cmds,
                                                );
                                            }
                                        }
                                        PendingInboundData::Binary(data) => {
                                            let plain_opt =
                                                self.peers.get_mut(&from).and_then(|p| {
                                                    p.inbound_skey.as_mut().and_then(|sk| {
                                                        sk.open_data_binary(
                                                            &self.cfg,
                                                            &self.room_id,
                                                            &from,
                                                            &data,
                                                        )
                                                    })
                                                });
                                            if let Some(plain) = plain_opt {
                                                cmds.push(RoomCommand::EmitBinary {
                                                    from: from.clone(),
                                                    data: plain.to_vec(),
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        "dskey" => {
                            if !was_verified {
                                return cmds;
                            }
                            let Ok(dskey_msg) = serde_json::from_value::<SkeyMessage>(val) else {
                                return cmds;
                            };
                            let del_invalid = self.peer_delegation_invalid(&from, now_ms);
                            let Some(p) = self.peers.get(&from) else {
                                return cmds;
                            };
                            let (min_gen, retired_epochs, id_keys) = (
                                p.min_dskey_gen,
                                p.retired_dskey_epochs.clone(),
                                p.identity_keys,
                            );
                            if del_invalid || dskey_msg.gen <= min_gen {
                                return cmds;
                            }
                            if let Some(incoming) = unwrap_direct_skey(
                                &self.cfg,
                                &self.room_id,
                                &from,
                                &self.self_peer_id,
                                &self.ephemeral_kem,
                                &dskey_msg,
                            ) {
                                if retired_epochs.contains(&incoming.epoch()) {
                                    return cmds;
                                }
                                let Some(spk) = incoming_spk(&dskey_msg) else {
                                    return cmds;
                                };
                                match (id_keys, &dskey_msg.id_sig) {
                                    (Some((ed_pub, mldsa_pub)), Some(sig)) => {
                                        if !verify_dskey_identity_sig(
                                            &self.cfg,
                                            &self.room_id,
                                            &from,
                                            &self.self_peer_id,
                                            &incoming.epoch(),
                                            dskey_msg.gen,
                                            dskey_msg.counter,
                                            &spk,
                                            &ed_pub,
                                            &mldsa_pub,
                                            sig,
                                        ) {
                                            return cmds;
                                        }
                                    }
                                    (None, None) => {}
                                    _ => return cmds,
                                }
                                let (pending_direct, pending_mixed) = {
                                    let peer = self.peers.get_mut(&from).expect("exists");
                                    let installed = match peer.inbound_dskey {
                                        Some(ref mut existing) => existing.install_update(incoming),
                                        None => {
                                            peer.inbound_dskey = Some(incoming.with_retired_epochs(
                                                peer.retired_dskey_epochs.clone(),
                                            ));
                                            true
                                        }
                                    };
                                    if !installed {
                                        return cmds;
                                    }
                                    peer.min_dskey_gen = dskey_msg.gen;
                                    peer.pending_direct_inbound_bytes = 0;
                                    let pd = std::mem::take(&mut peer.pending_direct_inbound);
                                    let pm = if peer.inbound_skey.is_none() {
                                        std::mem::take(&mut peer.pending_inbound)
                                    } else {
                                        VecDeque::new()
                                    };
                                    (pd, pm)
                                };
                                let mut remaining_mixed = VecDeque::new();
                                let mut remaining_mixed_bytes = 0usize;
                                for item in pending_mixed {
                                    match item {
                                        PendingInboundData::Json { env, from_dc } => {
                                            let inner_opt =
                                                self.peers.get_mut(&from).and_then(|p| {
                                                    p.inbound_dskey.as_mut().and_then(|dsk| {
                                                        dsk.open_direct_json(
                                                            &self.cfg,
                                                            &self.room_id,
                                                            &from,
                                                            &self.self_peer_id,
                                                            &env,
                                                        )
                                                    })
                                                });
                                            if let Some(inner) = inner_opt {
                                                self.handle_inner_data(
                                                    &from, &inner, from_dc, true, now_ms, rng,
                                                    &mut cmds,
                                                );
                                            } else {
                                                remaining_mixed_bytes = remaining_mixed_bytes
                                                    .saturating_add(env.ct.len());
                                                remaining_mixed.push_back(
                                                    PendingInboundData::Json { env, from_dc },
                                                );
                                            }
                                        }
                                        PendingInboundData::Binary(data) => {
                                            remaining_mixed_bytes = remaining_mixed_bytes
                                                .saturating_add(data.len());
                                            remaining_mixed
                                                .push_back(PendingInboundData::Binary(data));
                                        }
                                    }
                                }
                                if !remaining_mixed.is_empty() {
                                    if let Some(p) = self.peers.get_mut(&from) {
                                        p.pending_inbound = remaining_mixed;
                                        p.pending_inbound_bytes = remaining_mixed_bytes;
                                    }
                                } else if let Some(p) = self.peers.get_mut(&from) {
                                    if p.inbound_skey.is_none() {
                                        p.pending_inbound_bytes = 0;
                                    }
                                }
                                for item in pending_direct {
                                    match item {
                                        PendingInboundData::Json { env, from_dc } => {
                                            let inner_opt =
                                                self.peers.get_mut(&from).and_then(|p| {
                                                    p.inbound_dskey.as_mut().and_then(|dsk| {
                                                        dsk.open_direct_json(
                                                            &self.cfg,
                                                            &self.room_id,
                                                            &from,
                                                            &self.self_peer_id,
                                                            &env,
                                                        )
                                                    })
                                                });
                                            if let Some(inner) = inner_opt {
                                                self.handle_inner_data(
                                                    &from, &inner, from_dc, true, now_ms, rng,
                                                    &mut cmds,
                                                );
                                            }
                                        }
                                        PendingInboundData::Binary(data) => {
                                            let plain_opt =
                                                self.peers.get_mut(&from).and_then(|p| {
                                                    p.inbound_dskey.as_mut().and_then(|dsk| {
                                                        dsk.open_direct_binary(
                                                            &self.cfg,
                                                            &self.room_id,
                                                            &from,
                                                            &self.self_peer_id,
                                                            &data,
                                                        )
                                                    })
                                                });
                                            if let Some(plain) = plain_opt {
                                                cmds.push(RoomCommand::EmitBinary {
                                                    from: from.clone(),
                                                    data: plain.to_vec(),
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        "offer" => {
                            if self.is_offerer(&from) {
                                return cmds;
                            }
                            let offer_neg_id = val.get("neg_id").and_then(Value::as_u64);
                            if !self.peer_can_attempt_webrtc(&from) {
                                if let Some(nid) = offer_neg_id.filter(|&n| n > 0) {
                                    if let Some(p) = self.peers.get_mut(&from) {
                                        if nid > p.rtc_neg_id {
                                            p.dropped_offer_neg_id =
                                                p.dropped_offer_neg_id.max(nid);
                                        }
                                    }
                                }
                                return cmds;
                            }
                            let verified = self.verified_peers();
                            if !allows_direct_in_mesh(
                                &self.self_peer_id,
                                &from,
                                &verified,
                                self.limits.max_direct_peers,
                            ) {
                                if let Some(cmd) =
                                    self.seal_control_to(&from, r#"{"kind":"restart"}"#)
                                {
                                    cmds.push(cmd);
                                }
                                return cmds;
                            }
                            let Some(sdp) = val.get("sdp").and_then(Value::as_str) else {
                                return cmds;
                            };
                            let allow_direct = self.peer_allow_direct(&from);
                            let Some(clean_sdp) = sanitize_and_validate_sdp(sdp, allow_direct)
                            else {
                                if let Some(nid) = offer_neg_id.filter(|&n| n > 0) {
                                    if let Some(p) = self.peers.get_mut(&from) {
                                        if nid > p.rtc_neg_id {
                                            p.dropped_offer_neg_id =
                                                p.dropped_offer_neg_id.max(nid);
                                        }
                                    }
                                }
                                return cmds;
                            };
                            let relay_only = !allow_direct;
                            let peer = self.peers.get_mut(&from).expect("exists");
                            let need_new_pc = if let Some(nid) = offer_neg_id {
                                if nid == 0 || nid <= peer.rtc_neg_id {
                                    return cmds;
                                }
                                let need = peer.dc_created_relay_only != Some(relay_only)
                                    || peer.pc_answered_offer;
                                peer.rtc_neg_id = nid;
                                need
                            } else {
                                peer.dc_created_relay_only != Some(relay_only)
                            };
                            if need_new_pc {
                                if peer.dc_created_relay_only.is_some() || peer.dc_open {
                                    cmds.push(RoomCommand::ClosePeerConnection {
                                        peer_id: from.clone(),
                                    });
                                }
                                peer.dc_open = false;
                                peer.dc_created_relay_only = Some(relay_only);
                                cmds.push(RoomCommand::CreatePeerConnection {
                                    peer_id: from.clone(),
                                    channel_label: self.cfg.channel_label().to_string(),
                                    relay_only,
                                    ice_restart: false,
                                });
                            }
                            peer.dropped_offer_neg_id = 0;
                            peer.pc_answered_offer = true;
                            peer.dc_negotiation_started_ms = Some(now_ms);
                            cmds.push(RoomCommand::CreateAnswer {
                                peer_id: from,
                                remote_sdp: clean_sdp,
                            });
                        }
                        "answer" => {
                            if !self.peer_can_attempt_webrtc(&from) || !self.is_offerer(&from) {
                                return cmds;
                            }
                            let Some(sdp) = val.get("sdp").and_then(Value::as_str) else {
                                return cmds;
                            };
                            let allow_direct = self.peer_allow_direct(&from);
                            let Some(clean_sdp) = sanitize_and_validate_sdp(sdp, allow_direct)
                            else {
                                return cmds;
                            };
                            let ans_neg_id = val.get("neg_id").and_then(Value::as_u64);
                            let Some(peer) = self.peers.get_mut(&from) else {
                                return cmds;
                            };
                            if peer.dc_created_relay_only.is_none()
                                || peer.dc_open
                                || peer.pc_answered_offer
                            {
                                return cmds;
                            }
                            if let Some(nid) = ans_neg_id {
                                if nid != peer.rtc_neg_id {
                                    return cmds;
                                }
                            }
                            peer.pc_answered_offer = true;
                            cmds.push(RoomCommand::SetRemoteAnswer {
                                peer_id: from,
                                remote_sdp: clean_sdp,
                            });
                        }
                        "ice" => {
                            if !self.peer_can_attempt_webrtc(&from) {
                                return cmds;
                            }
                            let ice_neg_id = val.get("neg_id").and_then(Value::as_u64);
                            let Some(peer) = self.peers.get(&from) else {
                                return cmds;
                            };
                            if peer.dc_created_relay_only.is_none() {
                                return cmds;
                            }
                            if let Some(nid) = ice_neg_id {
                                if peer.rtc_neg_id > 0 && nid != peer.rtc_neg_id {
                                    return cmds;
                                }
                            }
                            let allow_direct = self.peer_allow_direct(&from);
                            let cand = match val.get("candidate") {
                                Some(Value::String(c)) => {
                                    match scrub_ice_candidate(c, allow_direct) {
                                        Some(scrubbed) => Some(scrubbed),
                                        None => return cmds,
                                    }
                                }
                                Some(Value::Null) | None => None,
                                _ => return cmds,
                            };
                            let sdp_mid = val
                                .get("sdpMid")
                                .and_then(Value::as_str)
                                .map(ToString::to_string);
                            let sdp_mline_index = val
                                .get("sdpMLineIndex")
                                .and_then(Value::as_u64)
                                .and_then(|n| u32::try_from(n).ok());
                            cmds.push(RoomCommand::AddIceCandidate {
                                peer_id: from,
                                candidate: cand,
                                sdp_mid,
                                sdp_mline_index,
                            });
                        }
                        "media_sig" => {
                            if !was_verified {
                                return cmds;
                            }
                            let policy = self.peer_media_rtc_policy(&from, now_ms);
                            if !policy.allowed {
                                return cmds;
                            }
                            let Some(sig) = val.get("sig") else {
                                return cmds;
                            };
                            let Some(clean) =
                                sanitize_media_signal_payload(sig, !policy.relay_only)
                            else {
                                return cmds;
                            };
                            cmds.push(RoomCommand::EmitMediaSignal {
                                from,
                                payload: clean,
                            });
                        }
                        "restart" => {
                            if !was_verified {
                                return cmds;
                            }
                            let ask = val.get("ask").and_then(Value::as_bool).unwrap_or(false);
                            let is_offerer = self.is_offerer(&from);
                            if ask && is_offerer {
                                let asked_relay = val.get("relay_only").and_then(Value::as_bool);
                                let ask_ans_neg_id =
                                    val.get("ans_neg_id").and_then(Value::as_u64);
                                let dropped_neg_id =
                                    val.get("dropped_neg_id").and_then(Value::as_u64);
                                let desired_relay = !self.peer_allow_direct(&from);
                                let (
                                    cur_relay,
                                    last_opt,
                                    last_fast_opt,
                                    dc_open,
                                    pc_answered_offer,
                                    offerer_neg_id,
                                    restart_attempt,
                                    pending_retry_ms,
                                ) = {
                                    let Some(p) = self.peers.get(&from) else {
                                        return cmds;
                                    };
                                    (
                                        p.dc_created_relay_only,
                                        p.last_restart_ask_ms,
                                        p.last_fast_restart_ms,
                                        p.dc_open,
                                        p.pc_answered_offer,
                                        p.rtc_neg_id,
                                        p.restart_attempt,
                                        p.next_retry_at_ms,
                                    )
                                };
                                // Ignore multi-socket reordered asks generated before the answerer
                                // answered the current negotiation.
                                if !dc_open
                                    && pc_answered_offer
                                    && ask_ans_neg_id.is_some_and(|a| a < offerer_neg_id)
                                {
                                    return cmds;
                                }
                                let peer_dropped_current =
                                    offerer_neg_id > 0 && dropped_neg_id == Some(offerer_neg_id);
                                // Ignore redundant restart asks during an in-flight unanswered negotiation on
                                // the matching policy unless the answerer explicitly reports having dropped
                                // this exact neg_id before granting trust.
                                if asked_relay == Some(desired_relay)
                                    && cur_relay == Some(desired_relay)
                                    && !dc_open
                                    && !pc_answered_offer
                                    && !peer_dropped_current
                                {
                                    return cmds;
                                }
                                let has_no_pc = cur_relay.is_none() && !dc_open;
                                let policy_mismatch =
                                    cur_relay.is_some() && cur_relay != Some(desired_relay);
                                let in_backoff = restart_attempt > 0 && pending_retry_ms.is_some();
                                let fast_window_available = last_fast_opt.is_none_or(|t| {
                                    now_ms.saturating_sub(t) >= self.limits.restart_cooldown_ms
                                });
                                // Allow at most one 500 ms fast convergence per restart_cooldown_ms window
                                // (and never preempt an active DcClosed/timeout backoff ladder on a rate-limited ask).
                                let fast_eligible = fast_window_available
                                    && !in_backoff
                                    && (has_no_pc
                                        || policy_mismatch
                                        || ((dc_open || pc_answered_offer)
                                            && asked_relay == Some(desired_relay)));
                                let cooldown = if fast_eligible {
                                    500.min(self.limits.restart_cooldown_ms)
                                } else {
                                    self.limits.restart_cooldown_ms
                                };
                                let allowed = match last_opt {
                                    None => true,
                                    Some(last) => now_ms.saturating_sub(last) >= cooldown,
                                };
                                let will_initiate =
                                    !(asked_relay == Some(true) && !self.has_turn_servers);
                                if allowed {
                                    let peer = self.peers.get_mut(&from).expect("exists");
                                    let had_pc =
                                        peer.dc_created_relay_only.is_some() || peer.dc_open;
                                    if !had_pc && !will_initiate {
                                        if peer.restart_attempt == 0 {
                                            peer.next_retry_at_ms = None;
                                        }
                                        return cmds;
                                    }
                                    if last_opt.is_some_and(|l| {
                                        now_ms.saturating_sub(l) < self.limits.restart_cooldown_ms
                                    }) {
                                        peer.last_fast_restart_ms = Some(now_ms);
                                    }
                                    peer.last_restart_ask_ms = Some(now_ms);
                                    peer.restart_attempt = 0;
                                    peer.next_retry_at_ms = None;
                                    peer.dc_open = false;
                                    peer.dc_created_relay_only = None;
                                    peer.pc_answered_offer = false;
                                    peer.dc_negotiation_started_ms = None;
                                    if had_pc {
                                        cmds.push(RoomCommand::ClosePeerConnection {
                                            peer_id: from.clone(),
                                        });
                                    }
                                    if will_initiate {
                                        self.maybe_initiate_webrtc(&from, now_ms, &mut cmds);
                                    }
                                } else {
                                    let pc_is_dead = !has_no_pc
                                        && (dc_open || pc_answered_offer || peer_dropped_current);
                                    if has_no_pc || pc_is_dead {
                                        let peer = self.peers.get_mut(&from).expect("exists");
                                        let was_dc_open = peer.dc_open;
                                        let prev_started = peer.dc_negotiation_started_ms;
                                        if pc_is_dead {
                                            cmds.push(RoomCommand::ClosePeerConnection {
                                                peer_id: from.clone(),
                                            });
                                            peer.dc_open = false;
                                            peer.dc_created_relay_only = None;
                                            peer.pc_answered_offer = false;
                                            peer.dc_negotiation_started_ms = None;
                                        }
                                        if !will_initiate {
                                            if peer.restart_attempt == 0 {
                                                peer.next_retry_at_ms = None;
                                            }
                                            if peer
                                                .last_fast_restart_ms
                                                .is_some_and(|t| t > now_ms)
                                            {
                                                peer.last_fast_restart_ms = None;
                                            }
                                        } else if !in_backoff {
                                            if let Some(last) = last_opt {
                                                let mut retry_at = last.saturating_add(cooldown);
                                                if pc_is_dead && !was_dc_open {
                                                    if let Some(started) = prev_started {
                                                        retry_at = retry_at.min(
                                                            started.saturating_add(
                                                                self.limits.dc_open_timeout_ms,
                                                            ),
                                                        );
                                                    }
                                                }
                                                if peer
                                                    .next_retry_at_ms
                                                    .is_none_or(|cur| retry_at < cur)
                                                {
                                                    peer.next_retry_at_ms = Some(retry_at);
                                                    if fast_eligible {
                                                        peer.last_fast_restart_ms = Some(retry_at);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                    return cmds;
                }

                // Otherwise try data path (group Sender Key, then pairwise direct Sender Key).
                if self.peer_delegation_invalid(&from, now_ms) {
                    self.evict_invalid_delegated_peers(now_ms, rng, &mut cmds);
                    return cmds;
                }
                let opened_opt = {
                    let peer = self.peers.get_mut(&from).expect("exists");
                    let group = peer
                        .inbound_skey
                        .as_mut()
                        .and_then(|sk| sk.open_data_json(&self.cfg, &self.room_id, &from, &env))
                        .map(|inner| (inner, false));
                    if group.is_some() {
                        group
                    } else {
                        peer.inbound_dskey
                            .as_mut()
                            .and_then(|dsk| {
                                dsk.open_direct_json(
                                    &self.cfg,
                                    &self.room_id,
                                    &from,
                                    &self.self_peer_id,
                                    &env,
                                )
                            })
                            .map(|inner| (inner, true))
                    }
                };
                if let Some((inner, is_direct)) = opened_opt {
                    self.handle_inner_data(&from, &inner, false, is_direct, now_ms, rng, &mut cmds);
                } else {
                    let peer = self.peers.get_mut(&from).expect("exists");
                    if peer.verified && peer.inbound_skey.is_none() {
                        if peer.pending_inbound.len() < MAX_PENDING_INBOUND_FRAMES
                            && peer.pending_inbound_bytes.saturating_add(payload.len())
                                <= self.limits.max_assembly_bytes
                        {
                            peer.pending_inbound_bytes += payload.len();
                            peer.pending_inbound.push_back(PendingInboundData::Json {
                                env,
                                from_dc: false,
                            });
                        }
                    } else if peer.verified && peer.inbound_dskey.is_none() {
                        if peer.pending_direct_inbound.len() < MAX_PENDING_INBOUND_FRAMES
                            && peer
                                .pending_direct_inbound_bytes
                                .saturating_add(payload.len())
                                <= self.limits.max_assembly_bytes
                        {
                            peer.pending_direct_inbound_bytes += payload.len();
                            peer.pending_direct_inbound
                                .push_back(PendingInboundData::Json {
                                    env,
                                    from_dc: false,
                                });
                        }
                    }
                }
            }

            RoomInput::DcText { from, text } => {
                if !is_valid_peer_id(&from) {
                    return cmds;
                }
                if self.peer_delegation_invalid(&from, now_ms) {
                    self.evict_invalid_delegated_peers(now_ms, rng, &mut cmds);
                    return cmds;
                }
                let Some(env) = JsonEnvelope::from_json_str(&text) else {
                    return cmds;
                };
                let opened_opt = match self.peers.get_mut(&from) {
                    Some(p) => {
                        let group = p
                            .inbound_skey
                            .as_mut()
                            .and_then(|sk| sk.open_data_json(&self.cfg, &self.room_id, &from, &env))
                            .map(|inner| (inner, false));
                        if group.is_some() {
                            group
                        } else {
                            p.inbound_dskey
                                .as_mut()
                                .and_then(|dsk| {
                                    dsk.open_direct_json(
                                        &self.cfg,
                                        &self.room_id,
                                        &from,
                                        &self.self_peer_id,
                                        &env,
                                    )
                                })
                                .map(|inner| (inner, true))
                        }
                    }
                    None => return cmds,
                };
                if let Some((inner, is_direct)) = opened_opt {
                    self.handle_inner_data(&from, &inner, true, is_direct, now_ms, rng, &mut cmds);
                } else if let Some(p) = self.peers.get_mut(&from) {
                    if p.verified && p.inbound_skey.is_none() {
                        if p.pending_inbound.len() < MAX_PENDING_INBOUND_FRAMES
                            && p.pending_inbound_bytes.saturating_add(text.len())
                                <= self.limits.max_assembly_bytes
                        {
                            p.pending_inbound_bytes += text.len();
                            p.pending_inbound
                                .push_back(PendingInboundData::Json { env, from_dc: true });
                        }
                    } else if p.verified && p.inbound_dskey.is_none() {
                        if p.pending_direct_inbound.len() < MAX_PENDING_INBOUND_FRAMES
                            && p.pending_direct_inbound_bytes.saturating_add(text.len())
                                <= self.limits.max_assembly_bytes
                        {
                            p.pending_direct_inbound_bytes += text.len();
                            p.pending_direct_inbound
                                .push_back(PendingInboundData::Json { env, from_dc: true });
                        }
                    }
                }
            }

            RoomInput::DcBinary { from, data } => {
                if !is_valid_peer_id(&from) {
                    return cmds;
                }
                if self.peer_delegation_invalid(&from, now_ms) {
                    self.evict_invalid_delegated_peers(now_ms, rng, &mut cmds);
                    return cmds;
                }
                if data.first() == Some(&PREFIX_BINARY_DIRECT) {
                    let plain_opt = match self.peers.get_mut(&from) {
                        Some(p) if p.inbound_dskey.is_none() => {
                            if p.verified
                                && p.pending_direct_inbound.len() < MAX_PENDING_INBOUND_FRAMES
                                && p.pending_direct_inbound_bytes.saturating_add(data.len())
                                    <= self.limits.max_assembly_bytes
                            {
                                p.pending_direct_inbound_bytes += data.len();
                                p.pending_direct_inbound
                                    .push_back(PendingInboundData::Binary(data));
                            }
                            return cmds;
                        }
                        Some(p) => p.inbound_dskey.as_mut().and_then(|dsk| {
                            dsk.open_direct_binary(
                                &self.cfg,
                                &self.room_id,
                                &from,
                                &self.self_peer_id,
                                &data,
                            )
                        }),
                        None => None,
                    };
                    if let Some(plain) = plain_opt {
                        cmds.push(RoomCommand::EmitBinary {
                            from,
                            data: plain.to_vec(),
                        });
                    }
                    return cmds;
                }
                let plain_opt = match self.peers.get_mut(&from) {
                    Some(p) if p.inbound_skey.is_none() => {
                        if p.verified
                            && p.pending_inbound.len() < MAX_PENDING_INBOUND_FRAMES
                            && p.pending_inbound_bytes.saturating_add(data.len())
                                <= self.limits.max_assembly_bytes
                        {
                            p.pending_inbound_bytes += data.len();
                            p.pending_inbound
                                .push_back(PendingInboundData::Binary(data));
                        }
                        return cmds;
                    }
                    Some(p) => p
                        .inbound_skey
                        .as_mut()
                        .and_then(|sk| sk.open_data_binary(&self.cfg, &self.room_id, &from, &data)),
                    None => None,
                };
                if let Some(plain) = plain_opt {
                    cmds.push(RoomCommand::EmitBinary {
                        from,
                        data: plain.to_vec(),
                    });
                }
            }

            RoomInput::DcOpen { peer_id } => {
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.dc_open = true;
                    peer.dc_negotiation_started_ms = None;
                    peer.restart_attempt = 0;
                    peer.next_retry_at_ms = None;
                }
            }

            RoomInput::DcClosed { peer_id } => {
                let is_offerer = self.is_offerer(&peer_id);
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.dc_open = false;
                    peer.dc_created_relay_only = None;
                    peer.pc_answered_offer = false;
                    peer.dc_negotiation_started_ms = None;
                    if is_offerer && peer.restart_attempt < RESTART_LADDER_MS.len() {
                        peer.next_retry_at_ms =
                            Some(now_ms + RESTART_LADDER_MS[peer.restart_attempt]);
                        peer.restart_attempt += 1;
                    }
                }
            }

            RoomInput::PubsubFrame { from, payload } => {
                if !is_valid_peer_id(&from) || from == self.self_peer_id {
                    return cmds;
                }
                if self.peer_delegation_invalid(&from, now_ms) {
                    self.evict_invalid_delegated_peers(now_ms, rng, &mut cmds);
                    return cmds;
                }
                let Some(env) = JsonEnvelope::from_json_str(&payload) else {
                    return cmds;
                };
                let inner_opt = self.peers.get_mut(&from).and_then(|p| {
                    p.inbound_skey
                        .as_mut()
                        .and_then(|sk| sk.open_data_json(&self.cfg, &self.room_id, &from, &env))
                });
                if let Some(inner) = inner_opt {
                    self.handle_inner_data(&from, &inner, false, false, now_ms, rng, &mut cmds);
                }
            }

            RoomInput::LocalOffer { peer_id, sdp } => {
                if !self.is_offerer(&peer_id) || !self.peer_can_attempt_webrtc(&peer_id) {
                    return cmds;
                }
                let Some(neg_id) = self
                    .peers
                    .get(&peer_id)
                    .filter(|p| p.dc_created_relay_only.is_some())
                    .map(|p| p.rtc_neg_id)
                else {
                    return cmds;
                };
                let allow_direct = self.peer_allow_direct(&peer_id);
                let Some(clean_sdp) = sanitize_and_validate_sdp(&sdp, allow_direct) else {
                    return cmds;
                };
                let inner = json!({ "kind": "offer", "sdp": clean_sdp, "neg_id": neg_id }).to_string();
                if let Some(cmd) = self.seal_control_to(&peer_id, &inner) {
                    cmds.push(cmd);
                }
            }

            RoomInput::LocalAnswer { peer_id, sdp } => {
                if self.is_offerer(&peer_id) || !self.peer_can_attempt_webrtc(&peer_id) {
                    return cmds;
                }
                let Some(neg_id) = self
                    .peers
                    .get(&peer_id)
                    .filter(|p| p.dc_created_relay_only.is_some())
                    .map(|p| p.rtc_neg_id)
                else {
                    return cmds;
                };
                let allow_direct = self.peer_allow_direct(&peer_id);
                let Some(clean_sdp) = sanitize_and_validate_sdp(&sdp, allow_direct) else {
                    return cmds;
                };
                let inner = if neg_id > 0 {
                    json!({ "kind": "answer", "sdp": clean_sdp, "neg_id": neg_id }).to_string()
                } else {
                    json!({ "kind": "answer", "sdp": clean_sdp }).to_string()
                };
                if let Some(cmd) = self.seal_control_to(&peer_id, &inner) {
                    cmds.push(cmd);
                }
            }

            RoomInput::LocalIceCandidate {
                peer_id,
                candidate,
                sdp_mid,
                sdp_mline_index,
            } => {
                if !self.peer_can_attempt_webrtc(&peer_id) {
                    return cmds;
                }
                let Some(neg_id) = self
                    .peers
                    .get(&peer_id)
                    .filter(|p| p.dc_created_relay_only.is_some())
                    .map(|p| p.rtc_neg_id)
                else {
                    return cmds;
                };
                let allow_direct = self.peer_allow_direct(&peer_id);
                let filtered = match candidate {
                    Some(c) => match scrub_ice_candidate(&c, allow_direct) {
                        Some(scrubbed) => Value::String(scrubbed),
                        None => return cmds, // dropped by firewall
                    },
                    None => Value::Null,
                };
                let mut msg = json!({
                    "kind": "ice",
                    "candidate": filtered,
                    "sdpMid": sdp_mid,
                    "sdpMLineIndex": sdp_mline_index,
                });
                if neg_id > 0 {
                    msg["neg_id"] = json!(neg_id);
                }
                let inner = msg.to_string();
                if let Some(cmd) = self.seal_control_to(&peer_id, &inner) {
                    cmds.push(cmd);
                }
            }

            RoomInput::SendJson { payload } => {
                if !self.check_self_delegation(now_ms, &mut cmds) {
                    return cmds;
                }
                let inner = json!({ "kind": "msg", "payload": payload }).to_string();
                if self.limits.cover_traffic.enabled && self.limits.cover_traffic.shape_real_traffic
                {
                    self.enqueue_shaped(
                        QueuedOutbound::Json {
                            json: inner,
                            target: None,
                        },
                        &mut cmds,
                    );
                } else {
                    self.flush_data_json(&inner, now_ms, rng, &mut cmds);
                }
            }

            RoomInput::SendBinary { data } => {
                if !self.check_self_delegation(now_ms, &mut cmds) {
                    return cmds;
                }
                if self.limits.cover_traffic.enabled && self.limits.cover_traffic.shape_real_traffic
                {
                    self.enqueue_shaped(
                        QueuedOutbound::Binary {
                            data,
                            target: None,
                        },
                        &mut cmds,
                    );
                } else {
                    self.flush_data_binary(&data, now_ms, rng, &mut cmds);
                }
            }

            RoomInput::SendRevocation { tombstone } => {
                if let Ok(rcmds) = self.send_revocation(now_ms, rng, tombstone) {
                    cmds.extend(rcmds);
                } else {
                    let _ = self.check_self_delegation(now_ms, &mut cmds);
                }
            }

            RoomInput::IngestRevocation { tombstone } => {
                let _ = self.apply_revocation(tombstone, false, now_ms, rng, &mut cmds);
            }

            RoomInput::PinRoot {
                root_fingerprint_hex,
            } => {
                let _ = self.revocations.pin_root(&root_fingerprint_hex);
            }

            RoomInput::ImportRevocations { store_json } => {
                if let Ok(imp_cmds) = self.import_revocations(now_ms, rng, &store_json) {
                    cmds.extend(imp_cmds);
                }
            }

            RoomInput::EnableMedia { enabled } => {
                cmds.extend(self.enable_media(now_ms, rng, enabled));
            }

            RoomInput::SendMediaSignal { to, payload } => {
                cmds.extend(self.send_media_signal(now_ms, &to, &payload));
            }

            RoomInput::SetPeerDirectTrust { peer_id, trusted } => {
                let (was_resolved, changed, verified) = {
                    let Some(peer) = self.peers.get_mut(&peer_id) else {
                        return cmds;
                    };
                    let wr = peer.direct_trust_resolved;
                    peer.direct_trust_resolved = true;
                    let ch = peer.trusted_direct != trusted;
                    peer.trusted_direct = trusted;
                    (wr, ch, peer.verified)
                };
                if !changed && was_resolved {
                    return cmds;
                }
                let allow_direct = self.peer_allow_direct(&peer_id);
                if changed {
                    cmds.push(RoomCommand::EmitDirectPolicyChanged {
                        peer_id: peer_id.clone(),
                        allow_direct,
                    });
                }
                if self.ip_privacy == IpPrivacy::TrustedDirect && verified {
                    let desired_relay_only = !allow_direct;
                    let (had_pc, cur_relay) = self
                        .peers
                        .get(&peer_id)
                        .map(|p| (p.dc_created_relay_only.is_some() || p.dc_open, p.dc_created_relay_only))
                        .unwrap_or((false, None));
                    let is_offerer = self.is_offerer(&peer_id);
                    if had_pc && cur_relay != Some(desired_relay_only) {
                        let peer = self.peers.get_mut(&peer_id).expect("exists");
                        cmds.push(RoomCommand::ClosePeerConnection {
                            peer_id: peer_id.clone(),
                        });
                        peer.dc_open = false;
                        peer.dc_created_relay_only = None;
                        peer.pc_answered_offer = false;
                        peer.dc_negotiation_started_ms = None;
                        peer.restart_attempt = 0;
                        peer.next_retry_at_ms = None;
                        if peer.last_fast_restart_ms.is_some_and(|t| t > now_ms) {
                            peer.last_fast_restart_ms = None;
                        }
                        if is_offerer {
                            self.maybe_initiate_webrtc(&peer_id, now_ms, &mut cmds);
                        } else {
                            self.emit_restart_ask(
                                &peer_id,
                                desired_relay_only,
                                allow_direct || self.has_turn_servers,
                                &mut cmds,
                            );
                            self.maybe_initiate_webrtc(&peer_id, now_ms, &mut cmds);
                        }
                    } else if !had_pc {
                        if is_offerer && !allow_direct && !self.has_turn_servers {
                            if let Some(peer) = self.peers.get_mut(&peer_id) {
                                if peer.restart_attempt == 0 {
                                    peer.next_retry_at_ms = None;
                                }
                                if peer.last_fast_restart_ms.is_some_and(|t| t > now_ms) {
                                    peer.last_fast_restart_ms = None;
                                }
                            }
                        }
                        let pending_dropped = if !is_offerer && allow_direct {
                            self.peers
                                .get(&peer_id)
                                .map(|p| p.dropped_offer_neg_id)
                                .unwrap_or(0)
                        } else {
                            0
                        };
                        if !is_offerer
                            && allow_direct
                            && (pending_dropped > 0 || (was_resolved && changed))
                        {
                            self.emit_restart_ask(&peer_id, desired_relay_only, true, &mut cmds);
                        }
                        self.maybe_initiate_webrtc(&peer_id, now_ms, &mut cmds);
                    }
                }
            }

            RoomInput::SetHasTurnServers { available } => {
                let became_available = available && !self.has_turn_servers;
                self.has_turn_servers = available;
                if available {
                    let peer_ids: Vec<String> = self.verified_peers();
                    for id in peer_ids.iter().cloned() {
                        if !self.is_offerer(&id)
                            && self.peer_can_attempt_webrtc(&id)
                            && allows_direct_in_mesh(
                                &self.self_peer_id,
                                &id,
                                &peer_ids,
                                self.limits.max_direct_peers,
                            )
                        {
                            let should_ask = self.peers.get(&id).is_some_and(|p| {
                                !p.dc_open
                                    && p.dc_created_relay_only.is_none()
                                    && (p.dropped_offer_neg_id > 0 || became_available)
                            });
                            if should_ask {
                                let desired_relay_only = !self.peer_allow_direct(&id);
                                self.emit_restart_ask(&id, desired_relay_only, true, &mut cmds);
                            }
                        }
                        self.maybe_initiate_webrtc(&id, now_ms, &mut cmds);
                    }
                }
            }

            RoomInput::TimerTick => {
                let _ = self.check_self_delegation(now_ms, &mut cmds);
                self.evict_invalid_delegated_peers(now_ms, rng, &mut cmds);
                let timed_out: Vec<String> = self
                    .peers
                    .iter()
                    .filter(|(_, p)| {
                        !p.verified
                            && now_ms.saturating_sub(p.first_seen_ms)
                                >= self.limits.hello_timeout_ms
                    })
                    .map(|(id, _)| id.clone())
                    .collect();
                for id in timed_out {
                    if let Some(p) = self.peers.remove(&id) {
                        self.record_departed_floor(id.clone(), p);
                    }
                    self.unverified_order.retain(|u| u != &id);
                }

                let peer_ids: Vec<String> = self.peers.keys().cloned().collect();
                for id in peer_ids {
                    let (dropped, dropped_direct) = {
                        let p = self.peers.get_mut(&id).expect("exists");
                        (
                            p.reassembler.expire(now_ms),
                            p.direct_reassembler.expire(now_ms),
                        )
                    };
                    for (cid, reason) in dropped.into_iter().chain(dropped_direct) {
                        cmds.push(RoomCommand::EmitAssemblyDropped {
                            from: id.clone(),
                            id: cid,
                            reason,
                        });
                    }
                    let unresolved_direct = self.ip_privacy == IpPrivacy::TrustedDirect
                        && self
                            .peers
                            .get(&id)
                            .is_some_and(|p| p.verified && !p.direct_trust_resolved);
                    if unresolved_direct {
                        if let Some(p) = self.peers.get_mut(&id) {
                            p.direct_trust_resolved = true;
                        }
                        self.maybe_initiate_webrtc(&id, now_ms, &mut cmds);
                    }
                    let dc_timed_out = self.peers.get(&id).is_some_and(|p| {
                        !p.dc_open
                            && p.dc_created_relay_only.is_some()
                            && p.dc_negotiation_started_ms.is_some_and(|started| {
                                now_ms.saturating_sub(started) >= self.limits.dc_open_timeout_ms
                            })
                    });
                    if dc_timed_out {
                        let is_offerer = self.is_offerer(&id);
                        cmds.push(RoomCommand::ClosePeerConnection {
                            peer_id: id.clone(),
                        });
                        if let Some(p) = self.peers.get_mut(&id) {
                            p.dc_created_relay_only = None;
                            p.pc_answered_offer = false;
                            p.dc_negotiation_started_ms = None;
                            if is_offerer {
                                if p.restart_attempt == 0 {
                                    p.restart_attempt = 1;
                                    p.next_retry_at_ms = Some(now_ms);
                                } else if p.restart_attempt < RESTART_LADDER_MS.len() {
                                    p.next_retry_at_ms =
                                        Some(now_ms + RESTART_LADDER_MS[p.restart_attempt]);
                                    p.restart_attempt += 1;
                                }
                            }
                        }
                    }
                    let due = self
                        .peers
                        .get(&id)
                        .and_then(|p| p.next_retry_at_ms)
                        .is_some_and(|t| now_ms >= t);
                    if due {
                        if let Some(p) = self.peers.get_mut(&id) {
                            p.next_retry_at_ms = None;
                        }
                        self.maybe_initiate_webrtc(&id, now_ms, &mut cmds);
                    }
                }

                if self.outbound_skey.needs_rotation(
                    now_ms,
                    self.limits.skey_rotate_frames,
                    self.limits.skey_rotate_age_ms,
                ) {
                    self.rotate_skey(now_ms, rng, &mut cmds);
                }

                if self.limits.cover_traffic.enabled
                    && self.next_chaff_at_ms.is_none_or(|t| now_ms >= t)
                {
                    let sent_bytes = if self.limits.cover_traffic.shape_real_traffic {
                        self.emit_shaped_slot(now_ms, rng, &mut cmds)
                    } else {
                        self.emit_chaff_frame(now_ms, rng, &mut cmds)
                    };
                    let sampled = sample_chaff_delay(&self.limits.cover_traffic, rng);
                    let rate_floor_ms = ((sent_bytes as u64).saturating_mul(1000))
                        / (self.limits.cover_traffic.max_bytes_per_sec as u64);
                    let floor_deadline = now_ms.saturating_add(rate_floor_ms);
                    self.chaff_not_before_ms = self.chaff_not_before_ms.max(floor_deadline);
                    self.next_chaff_at_ms = Some(
                        now_ms
                            .saturating_add(sampled)
                            .max(self.chaff_not_before_ms),
                    );
                }
            }
        }
        cmds
    }
}

fn next_u64(rng: &mut dyn EntropySource) -> u64 {
    let mut buf = [0u8; 8];
    rng.fill_bytes(&mut buf);
    u64::from_le_bytes(buf)
}

fn sample_uniform_u64(rng: &mut dyn EntropySource, bound: u64) -> u64 {
    if bound <= 1 {
        return 0;
    }
    let rem = (0u64.wrapping_sub(bound)) % bound;
    loop {
        let v = next_u64(rng);
        if v >= rem {
            return v % bound;
        }
    }
}

fn sample_chaff_delay(cfg: &CoverTrafficConfig, rng: &mut dyn EntropySource) -> u64 {
    match cfg.schedule {
        CoverSchedule::Steady => {
            if cfg.jitter_ms == 0 {
                return cfg.interval_ms;
            }
            let lo = cfg
                .interval_ms
                .saturating_sub(cfg.jitter_ms)
                .max(MIN_COVER_INTERVAL_MS);
            let hi = cfg
                .interval_ms
                .saturating_add(cfg.jitter_ms)
                .min(MAX_COVER_INTERVAL_MS)
                .max(lo);
            let span = hi - lo + 1;
            lo + sample_uniform_u64(rng, span)
        }
        CoverSchedule::Poisson => {
            let u = next_u64(rng);
            let u_unit = ((u >> 11) as f64 + 0.5) / ((1u64 << 53) as f64);
            let mean_tail = cfg.interval_ms.saturating_sub(MIN_COVER_INTERVAL_MS);
            let max_delay = cfg.interval_ms.saturating_mul(8).min(MAX_COVER_INTERVAL_MS);
            if mean_tail == 0 {
                return MIN_COVER_INTERVAL_MS;
            }
            let tail = (-u_unit.ln() * (mean_tail as f64)).round() as u64;
            MIN_COVER_INTERVAL_MS
                .saturating_add(tail)
                .min(max_delay)
        }
    }
}

fn build_chaff_inner_json(target_bucket: usize) -> String {
    const PREFIX: &str = r#"{"kind":"chaff","p":""#;
    const SUFFIX: &str = r#""}"#;
    const OVERHEAD: usize = PREFIX.len() + SUFFIX.len() + 64 + 1; // 21 + 2 + Ed25519 sig + 0x80
    let filler_len = target_bucket.saturating_sub(OVERHEAD);
    let mut s = String::with_capacity(PREFIX.len() + filler_len + SUFFIX.len());
    s.push_str(PREFIX);
    s.extend(std::iter::repeat_n('A', filler_len));
    s.push_str(SUFFIX);
    debug_assert_eq!(crate::padding::padded_length(64 + s.len()), Some(target_bucket));
    s
}

fn incoming_spk(msg: &SkeyMessage) -> Option<[u8; ED25519_PUB_LEN]> {
    URL_SAFE_NO_PAD.decode(&msg.spk).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestRng(u64);

    impl EntropySource for TestRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for b in dest.iter_mut() {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (self.0 >> 33) as u8;
            }
        }
    }

    #[test]
    fn early_dc_frames_before_skey_are_buffered_for_verified_peer_only() {
        let cfg = NamespaceConfig::new("test-ns").unwrap();
        let secret = RoomSecret::from_bytes(vec![0x42u8; 32]).unwrap();
        let mut rng_a = TestRng(1);
        let mut rng_b = TestRng(2);
        let mut a = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            None,
            IpPrivacy::TrustedDirect,
            false,
            RoomLimits::default(),
            1000,
            &mut rng_a,
        )
        .unwrap();
        let mut b = RoomEngine::new(
            cfg,
            secret,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            None,
            IpPrivacy::TrustedDirect,
            false,
            RoomLimits::default(),
            1000,
            &mut rng_b,
        )
        .unwrap();

        let cmds_a_roster = a.handle_input(
            1000,
            &mut rng_a,
            RoomInput::RosterUpdate {
                peers: vec!["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()],
            },
        );
        let cmds_b_roster = b.handle_input(
            1000,
            &mut rng_b,
            RoomInput::RosterUpdate {
                peers: vec!["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()],
            },
        );

        let a_hello = cmds_a_roster
            .iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload.clone()),
                _ => None,
            })
            .expect("a hello");
        let b_hello = cmds_b_roster
            .iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload.clone()),
                _ => None,
            })
            .expect("b hello");

        // Feed B's hello to A so A sends its skey to B.
        let a_after_b_hello = a.handle_input(
            1001,
            &mut rng_a,
            RoomInput::WsSignal {
                from: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
                payload: b_hello,
            },
        );
        let a_skey = a_after_b_hello
            .iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload.clone()),
                _ => None,
            })
            .expect("a skey");

        // Mark DC open on both sides and send a JSON msg + binary payload from A -> B.
        a.handle_input(
            1002,
            &mut rng_a,
            RoomInput::DcOpen {
                peer_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
        );
        let a_msg_cmds = a.handle_input(
            1002,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "kind": "early" }),
            },
        );
        let dc_text = a_msg_cmds
            .iter()
            .find_map(|c| match c {
                RoomCommand::SendDcText { text, .. } => Some(text.clone()),
                _ => None,
            })
            .expect("dc text");
        let a_bin_cmds = a.handle_input(
            1002,
            &mut rng_a,
            RoomInput::SendBinary {
                data: vec![1, 2, 3, 4],
            },
        );
        let dc_bin = a_bin_cmds
            .iter()
            .find_map(|c| match c {
                RoomCommand::SendDcBinary { data, .. } => Some(data.clone()),
                _ => None,
            })
            .expect("dc bin");

        // While B has NOT verified A yet, early DC frames must be dropped (not buffered).
        let unverified_cmds = b.handle_input(
            1003,
            &mut rng_b,
            RoomInput::DcText {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                text: dc_text.clone(),
            },
        );
        assert!(unverified_cmds.is_empty());
        assert!(b.peers["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
            .pending_inbound
            .is_empty());

        // Now verify A via hello (no skey yet).
        b.handle_input(
            1004,
            &mut rng_b,
            RoomInput::WsSignal {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                payload: a_hello,
            },
        );
        assert!(b.peers["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"].verified);
        assert!(b.peers["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
            .inbound_skey
            .is_none());

        // Early DC text + binary arrive before A's skey -> buffered!
        assert!(b
            .handle_input(
                1005,
                &mut rng_b,
                RoomInput::DcText {
                    from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                    text: dc_text,
                },
            )
            .is_empty());
        assert!(b
            .handle_input(
                1005,
                &mut rng_b,
                RoomInput::DcBinary {
                    from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                    data: dc_bin,
                },
            )
            .is_empty());
        assert_eq!(
            b.peers["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
                .pending_inbound
                .len(),
            2
        );

        // Once A's skey arrives, both buffered frames are drained and emitted in FIFO order.
        let flushed = b.handle_input(
            1006,
            &mut rng_b,
            RoomInput::WsSignal {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                payload: a_skey,
            },
        );
        assert!(b.peers["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
            .pending_inbound
            .is_empty());
        assert_eq!(
            b.peers["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"].pending_inbound_bytes,
            0
        );
        assert!(flushed.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { from, payload }
                if from == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" && payload == &json!({ "kind": "early" })
        )));
        assert!(flushed.iter().any(|c| matches!(
            c,
            RoomCommand::EmitBinary { from, data }
                if from == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" && data == &vec![1, 2, 3, 4]
        )));
    }

    fn connect_pair_with_limits(
        limits_a: RoomLimits,
        limits_b: RoomLimits,
        start_ms: u64,
    ) -> (RoomEngine, RoomEngine, TestRng, TestRng) {
        let cfg = NamespaceConfig::new("cover-ns/v1").unwrap();
        let secret = RoomSecret::from_bytes(vec![0x51u8; 32]).unwrap();
        let mut rng_a = TestRng(101);
        let mut rng_b = TestRng(202);
        let id_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let id_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut a = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            id_a.to_string(),
            None,
            IpPrivacy::WsOnly,
            false,
            limits_a,
            start_ms,
            &mut rng_a,
        )
        .unwrap();
        let mut b = RoomEngine::new(
            cfg,
            secret,
            id_b.to_string(),
            None,
            IpPrivacy::WsOnly,
            false,
            limits_b,
            start_ms,
            &mut rng_b,
        )
        .unwrap();

        let a_hello = a
            .handle_input(
                start_ms,
                &mut rng_a,
                RoomInput::RosterUpdate {
                    peers: vec![id_b.to_string()],
                },
            )
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .unwrap();
        let b_hello = b
            .handle_input(
                start_ms,
                &mut rng_b,
                RoomInput::RosterUpdate {
                    peers: vec![id_a.to_string()],
                },
            )
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .unwrap();

        let a_skey = a
            .handle_input(
                start_ms + 1,
                &mut rng_a,
                RoomInput::WsSignal {
                    from: id_b.to_string(),
                    payload: b_hello,
                },
            )
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .unwrap();
        let b_skey = b
            .handle_input(
                start_ms + 1,
                &mut rng_b,
                RoomInput::WsSignal {
                    from: id_a.to_string(),
                    payload: a_hello,
                },
            )
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .unwrap();
        a.handle_input(
            start_ms + 2,
            &mut rng_a,
            RoomInput::WsSignal {
                from: id_b.to_string(),
                payload: b_skey,
            },
        );
        b.handle_input(
            start_ms + 2,
            &mut rng_b,
            RoomInput::WsSignal {
                from: id_a.to_string(),
                payload: a_skey,
            },
        );
        (a, b, rng_a, rng_b)
    }

    #[test]
    fn chaff_buckets_exact_and_wire_indistinguishable_with_zero_emits() {
        for &b in &CHAFF_BUCKETS {
            let inner = build_chaff_inner_json(b);
            assert_eq!(crate::padding::padded_length(64 + inner.len()), Some(b));
        }

        let limits_a = RoomLimits {
            cover_traffic: CoverTrafficConfig {
                enabled: true,
                schedule: CoverSchedule::Steady,
                interval_ms: 500,
                jitter_ms: 0,
                min_pad_bytes: 512,
                max_pad_bytes: 512,
                max_bytes_per_sec: 262_144,
                suppress_when_active: false,
                shape_real_traffic: false,
            },
            ..RoomLimits::default()
        };
        let (mut a, mut b, mut rng_a, mut rng_b) =
            connect_pair_with_limits(limits_a, RoomLimits::default(), 1_000);
        assert_eq!(a.recommended_tick_ms(), 50);
        assert_eq!(b.recommended_tick_ms(), 500);

        // Chaff frame emitted at t = 1_500.
        let chaff_cmds = a.handle_input(1_500, &mut rng_a, RoomInput::TimerTick);
        let chaff_wire = chaff_cmds
            .iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload.clone()),
                _ => None,
            })
            .expect("chaff frame emitted");

        // Compare wire length against a real msg that lands in the same 512B bucket.
        let real_cmds = a.handle_input(
            1_510,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "text": "a".repeat(250) }),
            },
        );
        let real_wire = real_cmds
            .iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload.clone()),
                _ => None,
            })
            .expect("real frame emitted");
        assert_eq!(chaff_wire.len(), real_wire.len());

        // Deliver out of order: real first, then chaff -> real emitted, chaff silently discarded.
        let real_out = b.handle_input(
            1_520,
            &mut rng_b,
            RoomInput::WsSignal {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                payload: real_wire,
            },
        );
        assert!(real_out
            .iter()
            .any(|c| matches!(c, RoomCommand::EmitMessage { .. })));
        let chaff_out = b.handle_input(
            1_521,
            &mut rng_b,
            RoomInput::WsSignal {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                payload: chaff_wire,
            },
        );
        assert!(chaff_out.is_empty());

        // Interleaved follow-up message after chaff still verifies cleanly.
        let real_cmds_2 = a.handle_input(
            1_530,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "seq": 2 }),
            },
        );
        let real_wire_2 = real_cmds_2
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .unwrap();
        let out2 = b.handle_input(
            1_540,
            &mut rng_b,
            RoomInput::WsSignal {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                payload: real_wire_2,
            },
        );
        assert!(out2.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { payload, .. } if payload == &json!({ "seq": 2 })
        )));
    }

    #[test]
    fn chaff_empty_room_noop_anti_burst_and_suppress_when_active() {
        let cfg = NamespaceConfig::new("cover-empty/v1").unwrap();
        let secret = RoomSecret::from_bytes(vec![0x52u8; 32]).unwrap();
        let mut rng = TestRng(303);
        let limits = RoomLimits {
            cover_traffic: CoverTrafficConfig {
                enabled: true,
                schedule: CoverSchedule::Steady,
                interval_ms: 200,
                jitter_ms: 0,
                min_pad_bytes: 256,
                max_pad_bytes: 1_024,
                max_bytes_per_sec: 4_096,
                suppress_when_active: true,
                shape_real_traffic: false,
            },
            ..RoomLimits::default()
        };
        let mut empty = RoomEngine::new(
            cfg,
            secret,
            "cccccccccccccccccccccccccccccccc".to_string(),
            None,
            IpPrivacy::WsOnly,
            false,
            limits.clone(),
            1_000,
            &mut rng,
        )
        .unwrap();
        assert!(empty
            .handle_input(60_000, &mut rng, RoomInput::TimerTick)
            .is_empty());
        assert!(empty.pending_outbound.is_empty());

        // Wake-from-sleep anti-burst emits at most 1 frame after a 60s gap.
        let (mut a, _b, mut rng_a, _rng_b) =
            connect_pair_with_limits(limits, RoomLimits::default(), 1_000);
        let burst_cmds = a.handle_input(61_000, &mut rng_a, RoomInput::TimerTick);
        let chaff_count = burst_cmds
            .iter()
            .filter(|c| matches!(c, RoomCommand::SendWsSignal { .. }))
            .count();
        assert_eq!(chaff_count, 1);

        // Next tick 10ms later must NOT emit (paced by interval + rate_floor).
        assert!(a
            .handle_input(61_010, &mut rng_a, RoomInput::TimerTick)
            .is_empty());

        // Sending real data resets deadline when suppress_when_active is true.
        let _ = a.handle_input(
            61_150,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "active": true }),
            },
        );
        assert!(a
            .handle_input(61_300, &mut rng_a, RoomInput::TimerTick)
            .is_empty());
    }

    #[test]
    fn cover_traffic_rate_floor_poisson_clamping_and_partial_json() {
        // Multi-peer fan-out obeys max_bytes_per_sec pacing floor.
        let cfg = NamespaceConfig::new("cover-rate/v1").unwrap();
        let secret = RoomSecret::from_bytes(vec![0x53u8; 32]).unwrap();
        let mut rng_a = TestRng(404);
        let limits = RoomLimits {
            cover_traffic: CoverTrafficConfig {
                enabled: true,
                schedule: CoverSchedule::Steady,
                interval_ms: 100,
                jitter_ms: 0,
                min_pad_bytes: 16_384,
                max_pad_bytes: 16_384,
                max_bytes_per_sec: 4_096,
                suppress_when_active: true,
                shape_real_traffic: false,
            },
            ..RoomLimits::default()
        };
        let mut a = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            "11111111111111111111111111111111".to_string(),
            None,
            IpPrivacy::WsOnly,
            false,
            limits,
            1_000,
            &mut rng_a,
        )
        .unwrap();
        let mut b_rng = TestRng(405);
        let mut b = RoomEngine::new(
            cfg,
            secret,
            "22222222222222222222222222222222".to_string(),
            None,
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_000,
            &mut b_rng,
        )
        .unwrap();
        let b_hello = b
            .handle_input(
                1_000,
                &mut b_rng,
                RoomInput::RosterUpdate {
                    peers: vec!["11111111111111111111111111111111".to_string()],
                },
            )
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .unwrap();
        a.handle_input(
            1_000,
            &mut rng_a,
            RoomInput::RosterUpdate {
                peers: vec!["22222222222222222222222222222222".to_string()],
            },
        );
        a.handle_input(
            1_001,
            &mut rng_a,
            RoomInput::WsSignal {
                from: "22222222222222222222222222222222".to_string(),
                payload: b_hello,
            },
        );
        let first = a.handle_input(1_200, &mut rng_a, RoomInput::TimerTick);
        assert!(first
            .iter()
            .any(|c| matches!(c, RoomCommand::SendWsSignal { .. })));
        // 16 KiB bucket => >21 KB wire / 4096 B/s => >5s pacing floor even though interval_ms = 100.
        // Real send with suppress_when_active MUST NOT overwrite chaff_not_before_ms!
        let _ = a.handle_input(
            1_250,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "ping": 1 }),
            },
        );
        assert!(a
            .handle_input(2_000, &mut rng_a, RoomInput::TimerTick)
            .is_empty());
        assert!(!a
            .handle_input(7_000, &mut rng_a, RoomInput::TimerTick)
            .is_empty());

        // Poisson bounds and max_frame_bytes = 1024 clamping.
        let clamped = RoomLimits {
            max_frame_bytes: 1_024,
            cover_traffic: CoverTrafficConfig {
                enabled: true,
                schedule: CoverSchedule::Poisson,
                interval_ms: 10,
                jitter_ms: 999_999,
                min_pad_bytes: 16_384,
                max_pad_bytes: 65_536,
                max_bytes_per_sec: 1,
                suppress_when_active: false,
                shape_real_traffic: true,
            },
            ..RoomLimits::default()
        }
        .sanitized();
        assert_eq!(clamped.cover_traffic.interval_ms, MIN_COVER_INTERVAL_MS);
        assert_eq!(clamped.cover_traffic.jitter_ms, MAX_COVER_INTERVAL_MS);
        // 160 + (512 + 16).div_ceil(3) * 4 = 864 <= 1024, whereas 1024B bucket needs 1548B.
        assert_eq!(clamped.cover_traffic.min_pad_bytes, 512);
        assert_eq!(clamped.cover_traffic.max_pad_bytes, 512);
        assert_eq!(clamped.cover_traffic.max_bytes_per_sec, 4_096);
        for _ in 0..200 {
            let d = sample_chaff_delay(&clamped.cover_traffic, &mut rng_a);
            assert!((MIN_COVER_INTERVAL_MS..=800).contains(&d));
        }

        // Partial RoomLimits JSON deserialization fills defaults cleanly.
        let partial: RoomLimits = serde_json::from_str(r#"{"max_unverified_peers":12}"#).unwrap();
        assert_eq!(partial.max_unverified_peers, 12);
        assert!(!partial.cover_traffic.enabled);
        assert_eq!(partial.cover_traffic.schedule, CoverSchedule::Poisson);
        let partial_ct: RoomLimits =
            serde_json::from_str(r#"{"cover_traffic":{"enabled":true,"schedule":"steady"}}"#)
                .unwrap();
        assert!(partial_ct.cover_traffic.enabled);
        assert_eq!(partial_ct.cover_traffic.schedule, CoverSchedule::Steady);
        assert_eq!(partial_ct.cover_traffic.interval_ms, 2_000);
        assert!(partial_ct.cover_traffic.shape_real_traffic);
    }

    #[test]
    fn shaping_mode_holds_real_frames_until_slot_and_caps_dc_chaff() {
        let limits = RoomLimits {
            cover_traffic: CoverTrafficConfig {
                enabled: true,
                schedule: CoverSchedule::Steady,
                interval_ms: 500,
                jitter_ms: 0,
                min_pad_bytes: 256,
                max_pad_bytes: 16_384,
                max_bytes_per_sec: 262_144,
                suppress_when_active: false,
                shape_real_traffic: true,
            },
            ..RoomLimits::default()
        };
        let (mut a, mut b, mut rng_a, mut rng_b) =
            connect_pair_with_limits(limits, RoomLimits::default(), 1_000);
        assert_eq!(a.recommended_tick_ms(), 50);

        // In shaping mode, SendJson must NOT emit immediately off-grid.
        let immediate = a.handle_input(
            1_050,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "shaped": 1 }),
            },
        );
        assert!(immediate.is_empty());

        // Still before slot deadline (1_500): nothing leaves.
        assert!(a
            .handle_input(1_400, &mut rng_a, RoomInput::TimerTick)
            .is_empty());

        // Slot fires at 1_500: real frame replaces chaff (exactly 1 wire frame).
        let slot = a.handle_input(1_500, &mut rng_a, RoomInput::TimerTick);
        let wires: Vec<String> = slot
            .into_iter()
            .filter_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .collect();
        assert_eq!(wires.len(), 1);
        let out = b.handle_input(
            1_510,
            &mut rng_b,
            RoomInput::WsSignal {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                payload: wires[0].clone(),
            },
        );
        assert!(out.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { payload, .. } if payload == &json!({ "shaped": 1 })
        )));

        // Open DC and verify chaff frames never exceed the 12,288B bucket (so base64 ct fits).
        a.handle_input(
            1_520,
            &mut rng_a,
            RoomInput::DcOpen {
                peer_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
        );
        let mut t = 2_000u64;
        for _ in 0..30 {
            let cmds = a.handle_input(t, &mut rng_a, RoomInput::TimerTick);
            for c in cmds {
                if let RoomCommand::SendDcText { text, .. } = c {
                    let v: Value = serde_json::from_str(&text).unwrap();
                    let ct_len = STANDARD.decode(v["ct"].as_str().unwrap()).unwrap().len();
                    assert!(ct_len <= MAX_DC_CHAFF_BUCKET + 16);
                }
            }
            t += 600;
        }
        // Long interval scales tick cadence up to 1000ms.
        let slow_cfg = NamespaceConfig::new("cover-slow/v1").unwrap();
        let slow_sec = RoomSecret::from_bytes(vec![0x54u8; 32]).unwrap();
        let slow = RoomEngine::new(
            slow_cfg,
            slow_sec,
            "dddddddddddddddddddddddddddddddd".to_string(),
            None,
            IpPrivacy::WsOnly,
            false,
            RoomLimits {
                cover_traffic: CoverTrafficConfig {
                    enabled: true,
                    interval_ms: 300_000,
                    ..CoverTrafficConfig::default()
                },
                ..RoomLimits::default()
            },
            1_000,
            &mut rng_a,
        )
        .unwrap();
        assert_eq!(slow.recommended_tick_ms(), 1_000);
    }

    #[test]
    fn shaped_mode_delivers_100kb_json_and_binary_without_rechunking_and_pins_targets() {
        let limits = RoomLimits {
            cover_traffic: CoverTrafficConfig {
                enabled: true,
                schedule: CoverSchedule::Steady,
                interval_ms: 100,
                jitter_ms: 0,
                min_pad_bytes: 16_384,
                max_pad_bytes: 16_384,
                max_bytes_per_sec: 1_048_576,
                suppress_when_active: false,
                shape_real_traffic: true,
            },
            ..RoomLimits::default()
        };
        let (mut a, mut b, mut rng_a, mut rng_b) =
            connect_pair_with_limits(limits, RoomLimits::default(), 1_000);

        // 1) 100 KB JSON over /ws relay in shaped mode.
        let big_str = "z".repeat(100_000);
        let send_cmds = a.handle_input(
            1_010,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "big": big_str }),
            },
        );
        assert!(send_cmds.is_empty());
        let mut got_json = false;
        let mut t = 1_100u64;
        for _ in 0..40 {
            let cmds = a.handle_input(t, &mut rng_a, RoomInput::TimerTick);
            let wires: Vec<String> = cmds
                .into_iter()
                .filter_map(|c| match c {
                    RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                    _ => None,
                })
                .collect();
            assert!(wires.len() <= 1, "at most 1 frame per slot");
            for w in wires {
                let out = b.handle_input(
                    t + 1,
                    &mut rng_b,
                    RoomInput::WsSignal {
                        from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                        payload: w,
                    },
                );
                for ev in out {
                    match ev {
                        RoomCommand::EmitMessage { payload, .. } => {
                            assert_eq!(payload["big"].as_str().unwrap().len(), 100_000);
                            got_json = true;
                        }
                        RoomCommand::EmitAssemblyDropped { reason, .. } => {
                            panic!("unexpected assembly drop: {reason:?}");
                        }
                        _ => {}
                    }
                }
            }
            if got_json {
                break;
            }
            t += 150;
        }
        assert!(got_json, "100 KB shaped JSON was not delivered");

        // 2) 100 KB binary over open DataChannel in shaped mode (also verifies min_pad=16384 -> 12288 fallback).
        a.handle_input(
            t + 5,
            &mut rng_a,
            RoomInput::DcOpen {
                peer_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
        );
        let big_bin: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
        let bin_cmds = a.handle_input(
            t + 10,
            &mut rng_a,
            RoomInput::SendBinary {
                data: big_bin.clone(),
            },
        );
        assert!(bin_cmds.is_empty());
        let mut got_bin = false;
        let mut saw_chaff_after = false;
        t += 200;
        for _ in 0..45 {
            let cmds = a.handle_input(t, &mut rng_a, RoomInput::TimerTick);
            let dc_texts: Vec<String> = cmds
                .into_iter()
                .filter_map(|c| match c {
                    RoomCommand::SendDcText { text, .. } => Some(text),
                    _ => None,
                })
                .collect();
            assert!(dc_texts.len() <= 1, "at most 1 frame per slot");
            for txt in dc_texts {
                let v: Value = serde_json::from_str(&txt).unwrap();
                let ct_len = STANDARD.decode(v["ct"].as_str().unwrap()).unwrap().len();
                if got_bin {
                    assert_eq!(ct_len, MAX_DC_CHAFF_BUCKET + 16, "DC chaff fallback must be 12,288B");
                    saw_chaff_after = true;
                } else {
                    assert!(ct_len <= MAX_DC_CHAFF_BUCKET + 16);
                }
                let out = b.handle_input(
                    t + 1,
                    &mut rng_b,
                    RoomInput::DcText {
                        from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                        text: txt,
                    },
                );
                for ev in out {
                    match ev {
                        RoomCommand::EmitBinary { data, .. } => {
                            assert_eq!(data, big_bin);
                            got_bin = true;
                        }
                        RoomCommand::EmitAssemblyDropped { reason, .. } => {
                            panic!("unexpected assembly drop: {reason:?}");
                        }
                        _ => {}
                    }
                }
            }
            if got_bin && saw_chaff_after {
                break;
            }
            t += 150;
        }
        assert!(got_bin, "100 KB shaped binary over DC was not delivered");
        assert!(saw_chaff_after, "expected 12,288B chaff fallback on DC");

        // 3) Queue overflow emits explicit EmitAssemblyDropped (ByteLimitExceeded).
        let mut overflow_seen = false;
        for i in 0..70 {
            let cs = a.handle_input(
                t + i,
                &mut rng_a,
                RoomInput::SendJson {
                    payload: json!({ "n": i }),
                },
            );
            if cs.iter().any(|c| {
                matches!(
                    c,
                    RoomCommand::EmitAssemblyDropped { reason: DropReason::ByteLimitExceeded, .. }
                )
            }) {
                overflow_seen = true;
            }
        }
        assert!(overflow_seen, "expected overflow signal when shaped queue fills");

        // 4) Unfinishable multi-chunk message at slow interval emits Expired.
        let slow_limits = RoomLimits {
            max_assembly_age_ms: 500,
            cover_traffic: CoverTrafficConfig {
                enabled: true,
                schedule: CoverSchedule::Steady,
                interval_ms: 200,
                jitter_ms: 0,
                min_pad_bytes: 256,
                max_pad_bytes: 512,
                max_bytes_per_sec: 1_048_576,
                suppress_when_active: false,
                shape_real_traffic: true,
            },
            ..RoomLimits::default()
        };
        let (mut s_a, _s_b, mut sr_a, _sr_b) =
            connect_pair_with_limits(slow_limits, RoomLimits::default(), 1_000);
        s_a.handle_input(
            1_010,
            &mut sr_a,
            RoomInput::SendBinary {
                data: vec![9u8; 40_000],
            },
        );
        let dropped = s_a.handle_input(1_200, &mut sr_a, RoomInput::TimerTick);
        assert!(dropped.iter().any(|c| matches!(
            c,
            RoomCommand::EmitAssemblyDropped { reason: DropReason::Expired, .. }
        )));
        // Slot still emits a cover chaff frame instead of leaving an empty gap.
        assert!(dropped.iter().any(|c| matches!(
            c,
            RoomCommand::SendWsSignal { .. }
        )));

        // Small binary (< 16 KB) on open DC in shaped mode MUST go out as SendDcText, never SendDcBinary.
        s_a.handle_input(
            1_210,
            &mut sr_a,
            RoomInput::DcOpen {
                peer_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
        );
        s_a.handle_input(
            1_220,
            &mut sr_a,
            RoomInput::SendBinary {
                data: vec![7u8; 4_000],
            },
        );
        let dc_bin_slot = s_a.handle_input(1_600, &mut sr_a, RoomInput::TimerTick);
        assert!(dc_bin_slot.iter().any(|c| matches!(c, RoomCommand::SendDcText { .. })));
        assert!(!dc_bin_slot.iter().any(|c| matches!(c, RoomCommand::SendDcBinary { .. })));
    }
}
