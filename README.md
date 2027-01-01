> **Warranty Disclaimer:** This software is provided **"AS IS"**, without warranty
> of any kind, express or implied, including but not limited to merchantability,
> fitness for a particular purpose, and non-infringement. It has **not** undergone
> an independent security audit, may contain bugs, and is published with no support
> guarantee or SLA. See [LICENSE](LICENSE) (Apache License 2.0).

# ap2p-swift

Swift 6 SDK for the white-label AP2P E2E v1 protocol, backed by `ap2p-ffi`
(UniFFI bindings over the sans-I/O Rust `ap2p-core` crate).

## Highlights

- **White-label only:** callers must supply an explicit `namespace`.
- **Hybrid post-quantum E2E:** `X25519 + ML-KEM-1024`, `Ed25519 + ML-DSA-65`, 60-digit safety numbers, `Room`, `Session`, and `MailboxClient` with adaptive slow-link replay.
- **Private by default:** `ipPrivacy: .trustedDirect` with default-deny `allowsDirect: { _, _ in false }`, plus `.turnOnly` and `.wsOnly`.
- **Custody helpers:** `KeychainCustody` (Security framework `kSecClassGenericPassword`, pluggable backend) and `FileCustody` (`0600` keyfile + anti-rollback `SealedStateGuard`).
- **Proxy support for `ws_only`:** SOCKS5 (RFC 1928 `ATYP=0x03` domain framing) and HTTP `CONNECT` via `ProxyConfig`.
- **Redacted formatting:** every secret and engine type returns `"<redacted>"` from `description` and `debugDescription`, and supports deterministic `.dispose()`.
- **Multi-home striping & failover:** configure `[RoomEndpoint]`, `[MailboxEndpoint]`, or `[PinEndpoint]` plus `encodeMultiInviteFragment` / `parseMultiInviteFragment` across independent operators.
- **Encrypted blobs & CAR/CID pinning:** `PinClient` (`putBlob`, `putBlobChunked`, `getBlob`, `getBlobChunked`) with adaptive CARv1 (`<= 64 MiB`) and resumable block-by-block fallback (`<= 256 MiB`), plus DataChannel `BlobSender` / `BlobReceiver`.
- **Opt-in cover traffic:** `CoverTrafficConfig` (`CoverSchedule.steady` / `.poisson`) emits padded AEAD-encrypted chaff frames driven by room ticks.
- **Multi-device delegation & revocation:** root `HybridIdentity` issues JSON delegation certificates and revocation tombstones (`createDeviceLinkRequestJSON`, `issueDelegationCertJSON`, `withDelegationJSON`, `issueRevocationTombstoneJSON`) tracked by `RevocationStore`, exposing `PeerDelegationInfo` on verified room peers.
- **Post-quantum E2E media (`SFrame`):** RFC 9605 `AES_256_GCM_SHA512_128` frame encryption hooks via `MediaEpochKey`, `SFrameSender`, and `SFrameReceiver` bound to verified room sender keys (`outboundMediaKey()`, `inboundMediaKey(peerId:)`, `rotateMediaEpoch()`).

## Notice

This package includes unmodified Mozilla UniFFI generated binding scaffolding (MPL-2.0) wrapping the Apache-2.0 `ap2p-core` Rust library.

## Build & Test

Build the local XCFramework and run tests:

```sh
./scripts/build-native.sh && swift test
```
