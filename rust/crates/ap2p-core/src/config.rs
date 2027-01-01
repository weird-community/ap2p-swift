use crate::error::CoreError;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

/// Caller-supplied white-label namespace configuration.
///
/// No vendor default is ever provided; `namespace` must be passed explicitly.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NamespaceConfig {
    namespace: String,
    channel_label: String,
    storage_prefix: String,
}

impl Serialize for NamespaceConfig {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("NamespaceConfig", 3)?;
        s.serialize_field("namespace", &self.namespace)?;
        s.serialize_field("channel_label", &self.channel_label)?;
        s.serialize_field("storage_prefix", &self.storage_prefix)?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for NamespaceConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = Value::deserialize(deserializer)?;
        let o = v
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("expected object"))?;
        let ns = o
            .get("namespace")
            .and_then(Value::as_str)
            .ok_or_else(|| serde::de::Error::custom("missing namespace"))?;
        let mut cfg = Self::new(ns).map_err(serde::de::Error::custom)?;
        if let Some(lv) = o.get("channel_label") {
            let label = lv
                .as_str()
                .ok_or_else(|| serde::de::Error::custom("channel_label must be a string"))?;
            cfg = cfg
                .with_channel_label(label)
                .map_err(serde::de::Error::custom)?;
        }
        if let Some(pv) = o.get("storage_prefix") {
            let prefix = pv
                .as_str()
                .ok_or_else(|| serde::de::Error::custom("storage_prefix must be a string"))?;
            cfg = cfg
                .with_storage_prefix(prefix)
                .map_err(serde::de::Error::custom)?;
        }
        Ok(cfg)
    }
}

impl NamespaceConfig {
    /// Validates `namespace` against `^[A-Za-z0-9._/-]{1,128}$`.
    /// Defaults both `channel_label` and `storage_prefix` to `namespace`.
    pub fn new(namespace: impl Into<String>) -> Result<Self, CoreError> {
        let ns = namespace.into();
        if !is_valid_namespace(&ns) {
            return Err(CoreError::InvalidNamespace);
        }
        Ok(Self {
            channel_label: ns.clone(),
            storage_prefix: ns.clone(),
            namespace: ns,
        })
    }

    /// Overrides the WebRTC data-channel label (`1..=255` UTF-8 bytes).
    pub fn with_channel_label(mut self, label: impl Into<String>) -> Result<Self, CoreError> {
        let label = label.into();
        if label.is_empty() || label.len() > 255 {
            return Err(CoreError::InvalidChannelLabel);
        }
        self.channel_label = label;
        Ok(self)
    }

    /// Overrides the local storage/keychain/WebLock prefix (`1..=128` UTF-8 bytes).
    /// Never transmitted on the wire.
    pub fn with_storage_prefix(mut self, prefix: impl Into<String>) -> Result<Self, CoreError> {
        let prefix = prefix.into();
        if prefix.is_empty() || prefix.len() > 128 {
            return Err(CoreError::InvalidStoragePrefix);
        }
        self.storage_prefix = prefix;
        Ok(self)
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn channel_label(&self) -> &str {
        &self.channel_label
    }

    pub fn storage_prefix(&self) -> &str {
        &self.storage_prefix
    }
}

/// Validates ASCII `^[A-Za-z0-9._/-]{1,128}$`.
pub fn is_valid_namespace(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

/// IP privacy policy governing WebRTC ICE and SDP handling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IpPrivacy {
    /// Signaling `/ws` relay only; zero WebRTC, UDP, STUN, or TURN traffic.
    WsOnly,
    /// WebRTC strictly via TURN behind the core SDP/ICE firewall; fails closed to `/ws` without TURN.
    TurnOnly,
    /// Default: starts behind TURN + firewall (or `/ws` without TURN), promoting only peers
    /// explicitly approved by `allows_direct(peer)` (default-deny `false`).
    #[default]
    TrustedDirect,
    /// Explicit opt-in: full ICE (`host` + `srflx` + `relay`) for all verified room members.
    Direct,
}

impl Serialize for IpPrivacy {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let s = match self {
            Self::WsOnly => "ws_only",
            Self::TurnOnly => "turn_only",
            Self::TrustedDirect => "trusted_direct",
            Self::Direct => "direct",
        };
        serializer.serialize_str(s)
    }
}

impl<'de> Deserialize<'de> for IpPrivacy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "ws_only" => Ok(Self::WsOnly),
            "turn_only" => Ok(Self::TurnOnly),
            "trusted_direct" => Ok(Self::TrustedDirect),
            "direct" => Ok(Self::Direct),
            _ => Err(serde::de::Error::custom("invalid ip_privacy")),
        }
    }
}

/// Time-bucketing policy for offline mailbox room IDs and keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailboxRotation {
    /// Default: daily UTC bucket `floor(unix_epoch_s / 86400)` as decimal ASCII.
    DailyUtc { lookback_days: u32 },
    /// Opt-in: single static bucket `"static"` for deployments pinning long-lived mailbox tokens.
    Static,
}

impl Default for MailboxRotation {
    fn default() -> Self {
        Self::DailyUtc { lookback_days: 7 }
    }
}

impl Serialize for MailboxRotation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self {
            Self::Static => serializer.serialize_str("static"),
            Self::DailyUtc { lookback_days } => {
                let mut s = serializer.serialize_struct("MailboxRotation", 1)?;
                s.serialize_field("daily_utc", &serde_json::json!({ "lookback_days": lookback_days }))?;
                s.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for MailboxRotation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        match v {
            Value::String(ref s) if s == "static" => Ok(Self::Static),
            Value::Object(ref o) => {
                let d = o
                    .get("daily_utc")
                    .and_then(Value::as_object)
                    .ok_or_else(|| serde::de::Error::custom("invalid mailbox rotation"))?;
                let raw = d
                    .get("lookback_days")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| serde::de::Error::custom("missing lookback_days"))?;
                let lookback_days = u32::try_from(raw)
                    .map_err(|_| serde::de::Error::custom("invalid lookback_days"))?;
                Ok(Self::DailyUtc { lookback_days })
            }
            _ => Err(serde::de::Error::custom("invalid mailbox rotation")),
        }
    }
}

/// Allowed padded plaintext bucket sizes (in bytes) for cover chaff frames.
pub const CHAFF_BUCKETS: [usize; 8] = [256, 512, 1024, 2048, 4096, 8192, 12288, 16384];
pub const MIN_COVER_INTERVAL_MS: u64 = 100;
pub const MAX_COVER_INTERVAL_MS: u64 = 300_000;
pub const MIN_COVER_BYTES_PER_SEC: usize = 4_096;
pub const MAX_COVER_BYTES_PER_SEC: usize = 1_048_576;
pub const DEFAULT_COVER_BYTES_PER_SEC: usize = 262_144;
pub const MAX_DC_CHAFF_BUCKET: usize = 12_288;

/// Inter-arrival schedule for opt-in cover-traffic chaff frames.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CoverSchedule {
    Steady,
    #[default]
    Poisson,
}

impl Serialize for CoverSchedule {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match self {
            Self::Steady => "steady",
            Self::Poisson => "poisson",
        })
    }
}

impl<'de> Deserialize<'de> for CoverSchedule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "steady" => Ok(Self::Steady),
            "poisson" => Ok(Self::Poisson),
            _ => Err(serde::de::Error::custom("invalid cover schedule")),
        }
    }
}

/// Opt-in traffic-analysis resistance configuration for `RoomEngine`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverTrafficConfig {
    pub enabled: bool,
    pub schedule: CoverSchedule,
    pub interval_ms: u64,
    pub jitter_ms: u64,
    pub min_pad_bytes: usize,
    pub max_pad_bytes: usize,
    pub max_bytes_per_sec: usize,
    pub suppress_when_active: bool,
    pub shape_real_traffic: bool,
}

impl Serialize for CoverTrafficConfig {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("CoverTrafficConfig", 9)?;
        s.serialize_field("enabled", &self.enabled)?;
        s.serialize_field("schedule", &self.schedule)?;
        s.serialize_field("interval_ms", &self.interval_ms)?;
        s.serialize_field("jitter_ms", &self.jitter_ms)?;
        s.serialize_field("min_pad_bytes", &self.min_pad_bytes)?;
        s.serialize_field("max_pad_bytes", &self.max_pad_bytes)?;
        s.serialize_field("max_bytes_per_sec", &self.max_bytes_per_sec)?;
        s.serialize_field("suppress_when_active", &self.suppress_when_active)?;
        s.serialize_field("shape_real_traffic", &self.shape_real_traffic)?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for CoverTrafficConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        let o = v
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("expected object"))?;
        let mut cfg = Self::default();
        if let Some(x) = o.get("enabled") {
            cfg.enabled = x
                .as_bool()
                .ok_or_else(|| serde::de::Error::custom("invalid enabled"))?;
        }
        if let Some(x) = o.get("schedule") {
            cfg.schedule = match x.as_str() {
                Some("steady") => CoverSchedule::Steady,
                Some("poisson") => CoverSchedule::Poisson,
                _ => return Err(serde::de::Error::custom("invalid schedule")),
            };
        }
        if let Some(x) = o.get("interval_ms") {
            cfg.interval_ms = x
                .as_u64()
                .ok_or_else(|| serde::de::Error::custom("invalid interval_ms"))?;
        }
        if let Some(x) = o.get("jitter_ms") {
            cfg.jitter_ms = x
                .as_u64()
                .ok_or_else(|| serde::de::Error::custom("invalid jitter_ms"))?;
        }
        if let Some(x) = o.get("min_pad_bytes") {
            let n = x
                .as_u64()
                .ok_or_else(|| serde::de::Error::custom("invalid min_pad_bytes"))?;
            cfg.min_pad_bytes = usize::try_from(n)
                .map_err(|_| serde::de::Error::custom("invalid min_pad_bytes"))?;
        }
        if let Some(x) = o.get("max_pad_bytes") {
            let n = x
                .as_u64()
                .ok_or_else(|| serde::de::Error::custom("invalid max_pad_bytes"))?;
            cfg.max_pad_bytes = usize::try_from(n)
                .map_err(|_| serde::de::Error::custom("invalid max_pad_bytes"))?;
        }
        if let Some(x) = o.get("max_bytes_per_sec") {
            let n = x
                .as_u64()
                .ok_or_else(|| serde::de::Error::custom("invalid max_bytes_per_sec"))?;
            cfg.max_bytes_per_sec = usize::try_from(n)
                .map_err(|_| serde::de::Error::custom("invalid max_bytes_per_sec"))?;
        }
        if let Some(x) = o.get("suppress_when_active") {
            cfg.suppress_when_active = x
                .as_bool()
                .ok_or_else(|| serde::de::Error::custom("invalid suppress_when_active"))?;
        }
        if let Some(x) = o.get("shape_real_traffic") {
            cfg.shape_real_traffic = x
                .as_bool()
                .ok_or_else(|| serde::de::Error::custom("invalid shape_real_traffic"))?;
        }
        Ok(cfg)
    }
}

impl Default for CoverTrafficConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            schedule: CoverSchedule::Poisson,
            interval_ms: 2_000,
            jitter_ms: 1_000,
            min_pad_bytes: 256,
            max_pad_bytes: 1_024,
            max_bytes_per_sec: DEFAULT_COVER_BYTES_PER_SEC,
            suppress_when_active: false,
            shape_real_traffic: true,
        }
    }
}

impl CoverTrafficConfig {
    /// Clamps intervals, byte caps, and pad bucket bounds to safe, wire-valid values.
    pub fn sanitized(mut self, max_frame_bytes: usize) -> Self {
        self.interval_ms = self
            .interval_ms
            .clamp(MIN_COVER_INTERVAL_MS, MAX_COVER_INTERVAL_MS);
        self.jitter_ms = self.jitter_ms.min(MAX_COVER_INTERVAL_MS);
        self.max_bytes_per_sec = self
            .max_bytes_per_sec
            .clamp(MIN_COVER_BYTES_PER_SEC, MAX_COVER_BYTES_PER_SEC);
        let max_allowed_bucket = CHAFF_BUCKETS
            .iter()
            .copied()
            .filter(|&b| 160 + (b + 16).div_ceil(3) * 4 <= max_frame_bytes)
            .max()
            .unwrap_or(CHAFF_BUCKETS[0]);
        let min_target = self.min_pad_bytes.min(max_allowed_bucket);
        self.min_pad_bytes = CHAFF_BUCKETS
            .iter()
            .copied()
            .find(|&b| b >= min_target && b <= max_allowed_bucket)
            .unwrap_or(max_allowed_bucket);
        let max_target = self.max_pad_bytes.clamp(self.min_pad_bytes, max_allowed_bucket);
        self.max_pad_bytes = CHAFF_BUCKETS
            .iter()
            .copied()
            .find(|&b| b >= max_target && b <= max_allowed_bucket)
            .unwrap_or(max_allowed_bucket)
            .clamp(self.min_pad_bytes, max_allowed_bucket);
        self
    }
}

/// Configurable resource bounds for `RoomEngine` and wire parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomLimits {
    pub max_unverified_peers: usize,
    pub hello_timeout_ms: u64,
    pub max_direct_peers: Option<usize>,
    pub max_concurrent_assemblies: usize,
    pub max_assembly_bytes: usize,
    pub max_assembly_age_ms: u64,
    pub max_json_depth: usize,
    pub max_frame_bytes: usize,
    pub restart_cooldown_ms: u64,
    pub skey_rotate_frames: u32,
    pub skey_rotate_age_ms: u64,
    pub dc_open_timeout_ms: u64,
    pub cover_traffic: CoverTrafficConfig,
}

impl Serialize for RoomLimits {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("RoomLimits", 13)?;
        s.serialize_field("max_unverified_peers", &self.max_unverified_peers)?;
        s.serialize_field("hello_timeout_ms", &self.hello_timeout_ms)?;
        s.serialize_field("max_direct_peers", &self.max_direct_peers)?;
        s.serialize_field("max_concurrent_assemblies", &self.max_concurrent_assemblies)?;
        s.serialize_field("max_assembly_bytes", &self.max_assembly_bytes)?;
        s.serialize_field("max_assembly_age_ms", &self.max_assembly_age_ms)?;
        s.serialize_field("max_json_depth", &self.max_json_depth)?;
        s.serialize_field("max_frame_bytes", &self.max_frame_bytes)?;
        s.serialize_field("restart_cooldown_ms", &self.restart_cooldown_ms)?;
        s.serialize_field("skey_rotate_frames", &self.skey_rotate_frames)?;
        s.serialize_field("skey_rotate_age_ms", &self.skey_rotate_age_ms)?;
        s.serialize_field("dc_open_timeout_ms", &self.dc_open_timeout_ms)?;
        s.serialize_field("cover_traffic", &self.cover_traffic)?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for RoomLimits {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        let o = v
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("expected object"))?;
        let mut l = Self::default();
        let get_usize = |k: &str| -> Result<Option<usize>, D::Error> {
            match o.get(k) {
                None => Ok(None),
                Some(x) => {
                    let n = x
                        .as_u64()
                        .ok_or_else(|| serde::de::Error::custom("invalid integer"))?;
                    Ok(Some(
                        usize::try_from(n).map_err(|_| serde::de::Error::custom("overflow"))?,
                    ))
                }
            }
        };
        let get_u64 = |k: &str| -> Result<Option<u64>, D::Error> {
            match o.get(k) {
                None => Ok(None),
                Some(x) => Ok(Some(
                    x.as_u64()
                        .ok_or_else(|| serde::de::Error::custom("invalid integer"))?,
                )),
            }
        };
        if let Some(x) = get_usize("max_unverified_peers")? {
            l.max_unverified_peers = x;
        }
        if let Some(x) = get_u64("hello_timeout_ms")? {
            l.hello_timeout_ms = x;
        }
        if let Some(x) = o.get("max_direct_peers") {
            l.max_direct_peers = if x.is_null() {
                None
            } else {
                let n = x
                    .as_u64()
                    .ok_or_else(|| serde::de::Error::custom("invalid max_direct_peers"))?;
                Some(usize::try_from(n).map_err(|_| serde::de::Error::custom("overflow"))?)
            };
        }
        if let Some(x) = get_usize("max_concurrent_assemblies")? {
            l.max_concurrent_assemblies = x;
        }
        if let Some(x) = get_usize("max_assembly_bytes")? {
            l.max_assembly_bytes = x;
        }
        if let Some(x) = get_u64("max_assembly_age_ms")? {
            l.max_assembly_age_ms = x;
        }
        if let Some(x) = get_usize("max_json_depth")? {
            l.max_json_depth = x;
        }
        if let Some(x) = get_usize("max_frame_bytes")? {
            l.max_frame_bytes = x;
        }
        if let Some(x) = get_u64("restart_cooldown_ms")? {
            l.restart_cooldown_ms = x;
        }
        if let Some(x) = get_u64("skey_rotate_frames")? {
            l.skey_rotate_frames =
                u32::try_from(x).map_err(|_| serde::de::Error::custom("overflow"))?;
        }
        if let Some(x) = get_u64("skey_rotate_age_ms")? {
            l.skey_rotate_age_ms = x;
        }
        if let Some(x) = get_u64("dc_open_timeout_ms")? {
            l.dc_open_timeout_ms = x;
        }
        if let Some(ct) = o.get("cover_traffic") {
            l.cover_traffic = CoverTrafficConfig::deserialize(ct)
                .map_err(|_| serde::de::Error::custom("invalid cover_traffic"))?;
        }
        Ok(l)
    }
}

impl RoomLimits {
    /// Clamps dangerous zero or extreme values so the room engine cannot livelock or stall.
    pub fn sanitized(mut self) -> Self {
        self.max_unverified_peers = self.max_unverified_peers.max(1);
        self.max_concurrent_assemblies = self.max_concurrent_assemblies.max(1);
        self.max_frame_bytes = self.max_frame_bytes.max(1024);
        self.max_json_depth = self.max_json_depth.clamp(1, 64);
        self.dc_open_timeout_ms = self.dc_open_timeout_ms.max(1_000);
        self.cover_traffic = self.cover_traffic.sanitized(self.max_frame_bytes);
        self
    }
}

impl Default for RoomLimits {
    fn default() -> Self {
        Self {
            max_unverified_peers: 1024,
            hello_timeout_ms: 10_000,
            max_direct_peers: None,
            max_concurrent_assemblies: 8,
            max_assembly_bytes: 8 * 1024 * 1024,
            max_assembly_age_ms: 60_000,
            max_json_depth: 32,
            max_frame_bytes: 65_536,
            restart_cooldown_ms: 30_000,
            skey_rotate_frames: 10_000,
            skey_rotate_age_ms: 3_600_000,
            dc_open_timeout_ms: 10_000,
            cover_traffic: CoverTrafficConfig::default(),
        }
    }
}
