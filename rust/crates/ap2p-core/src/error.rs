use core::fmt;

/// Errors returned by configuration, validation, capacity, or sealed-state checks.
///
/// Untrusted wire-decoding and AEAD opening routines intentionally return `Option`
/// rather than `CoreError` to enforce silent decrypt-or-drop behavior.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// `namespace` did not match `^[A-Za-z0-9._/-]{1,128}$`.
    InvalidNamespace,
    /// `channel_label` was empty or exceeded 255 UTF-8 bytes.
    InvalidChannelLabel,
    /// `storage_prefix` was empty or exceeded 128 UTF-8 bytes.
    InvalidStoragePrefix,
    /// Room secret was shorter than 16 bytes or invalid base64url.
    InvalidSecret,
    /// Peer ID was not 32 lowercase hexadecimal characters.
    InvalidPeerId,
    /// Identity seed or key material had an invalid length or encoding.
    InvalidKeyMaterial,
    /// A counter reached its maximum value and the session must rotate/fail closed.
    CounterOverflow,
    /// Payload exceeded the allowed maximum size.
    PayloadTooLarge,
    /// Required cryptographic operation failed (e.g. small-order DH key).
    CryptoFailure(&'static str),
    /// Sealed state decryption failed, belonged to a different namespace/prefix, or failed anti-rollback checks.
    SealedStateRejected(&'static str),
    /// Data requested before the peer's session state or `skey` is available.
    NotReady(&'static str),
    /// Target peer is not currently present and verified in the room.
    PeerNotVerified,
    /// Invalid caller-supplied input (for example, malformed invite endpoint or parameter).
    InvalidInput(&'static str),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidNamespace => write!(f, "invalid namespace"),
            Self::InvalidChannelLabel => write!(f, "invalid channel_label"),
            Self::InvalidStoragePrefix => write!(f, "invalid storage_prefix"),
            Self::InvalidSecret => write!(f, "invalid room secret"),
            Self::InvalidPeerId => write!(f, "invalid peer id"),
            Self::InvalidKeyMaterial => write!(f, "invalid key material"),
            Self::CounterOverflow => write!(f, "counter overflow"),
            Self::PayloadTooLarge => write!(f, "payload too large"),
            Self::CryptoFailure(msg) => write!(f, "crypto failure: {msg}"),
            Self::SealedStateRejected(msg) => write!(f, "sealed state rejected: {msg}"),
            Self::NotReady(msg) => write!(f, "not ready: {msg}"),
            Self::PeerNotVerified => write!(f, "peer not verified in room"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
        }
    }
}

impl std::error::Error for CoreError {}
