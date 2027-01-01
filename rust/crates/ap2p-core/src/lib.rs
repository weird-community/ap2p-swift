#![forbid(unsafe_code)]

//! Sans-I/O white-label AP2P E2E v1 protocol engine and cryptography.
//!
//! No network, filesystem, global clock, or OS RNG access lives in this crate.

pub mod blob;
pub mod chunking;
pub mod config;
pub mod delegation;
pub mod derivations;
pub mod envelope;
pub mod error;
pub mod identity;
pub mod ip_privacy;
pub mod json_guard;
pub mod mailbox;
pub mod media;
pub mod padding;
pub mod pq;
pub mod replay;
pub mod room;
pub mod sealed_state;
pub mod sender_key;
pub mod session;
pub mod transcript;

pub use config::{
    CoverSchedule, CoverTrafficConfig, IpPrivacy, MailboxRotation, NamespaceConfig, RoomLimits,
};
pub use delegation::{
    delegation_cert_hash, pairing_safety_number, validate_device_label, verify_delegation_cert,
    verify_device_link_request, verify_revocation_tombstone, DelegationCert, DeviceLinkRequest,
    PeerDelegationInfo, RevocationStore, RevocationTombstone, CAP_ALL, CAP_MAILBOX, CAP_ROOM,
    CAP_SESSION, MAX_DELEGATION_CLOCK_SKEW_S, MAX_DEVICE_LABEL_BYTES, MAX_PINNED_ROOTS,
    MAX_REVOKED_ITEMS_PER_ROOT, MAX_SAFE_JSON_UINT, MAX_UNPINNED_ROOTS,
};
pub use derivations::{is_valid_peer_id, RoomSecret};
pub use error::CoreError;
pub use identity::{
    encode_multi_invite_fragment, parse_multi_invite_fragment, verify_dskey_identity_sig,
    verify_identity_assertion_keys, verify_skey_identity_sig, Fingerprint, HybridIdentity,
    InviteData, PeerPublicKeys, SkeyIdentitySig, MAX_INVITE_ENDPOINTS, MAX_INVITE_ENDPOINT_LEN,
};
pub use mailbox::{MailboxEngine, MailboxPolledItem};
pub use media::{
    compute_group_safety_number, compute_peer_safety_number, decode_sframe_header,
    derive_media_epoch_key, derive_sframe_key_salt, encode_sframe_header, format_u64_hex,
    make_sframe_kid, media_step_base_key, media_step_next_rk, member_media_commitment,
    parse_u64_hex, sframe_nonce, split_sframe_kid, DerivedSFrameKey, MediaEpochKey,
    MemberIdentityBind, SFrameHeader, SFrameReceiver, SFrameSender, MAX_ACTIVE_STREAM_SLOTS,
    MAX_MEDIA_FRAME_BYTES, MAX_MEDIA_RATCHET_SKIP, MAX_MEDIA_RATCHET_STEP,
    MAX_RETAINED_MEDIA_STEPS, MAX_SFRAME_HEADER_LEN, MAX_UNENCRYPTED_PREFIX_BYTES,
    MEDIA_AUTO_RATCHET_CTR, MEDIA_PRIOR_EPOCH_GRACE_MS, MEDIA_PRIOR_EPOCH_MAX_FRAMES,
    MEDIA_REPLAY_WINDOW, SFRAME_CIPHER_SUITE_AES_256_GCM_SHA512_128, SFRAME_KEY_LEN,
    SFRAME_SALT_LEN, SFRAME_TAG_LEN,
};
pub use pq::EntropySource;
pub use room::{MediaRtcPolicy, RoomCommand, RoomEngine, RoomInput};
pub use sealed_state::SealedStateGuard;
pub use session::{OpenOutcome, PrivateBundle, PublicBundle, ResponderContext, Session};
