# ap2p-swift

White-label Swift SDK for the AP2P end-to-end encrypted protocol (E2E v1),
backed by a safe Rust core (`#![forbid(unsafe_code)]`, UniFFI) packaged as a
universal Apple XCFramework (`ios-arm64`, `ios-arm64_x86_64-simulator`,
`macos-arm64_x86_64`).

> **Disclaimer:** Provided **"AS IS"**, without warranty of any kind, under
> the **Apache License 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).
> The protocol and SDK have **not** undergone an independent cryptographic audit.

## Installation (Xcode / SwiftPM)

```swift
dependencies: [
    .package(url: "https://github.com/weird-community/ap2p-swift.git", from: "0.1.0"),
]
```

Products:
- **`Ap2p`**: rooms, unicast pairwise Sender Keys (`dskey`), mailbox, encrypted
  CAR/CID pin store, live `AP2F` blob streaming, identity delegation/revocation,
  `SFrame` media key derivation, and non-blocking async networking (including
  `SOCKS5 ATYP=0x03` / `HTTP CONNECT`).
- **`Ap2pWebRTC`** *(optional)*: `WebRTCPeerAdapter`, `TurnCredentialsProvider`,
  and `makeWebRTCRtcFactory(...)` backed by `stasel/WebRTC`.

## Key Features

- **Unicast & group E2E messaging:**
  - `room.sendJson(_:to:)` and `room.sendBinary(_:to:)` use a dedicated pairwise
    post-quantum Sender Key (`dskey`, binary prefix `0x03`) so non-target room
    members cannot decrypt frames and group ratchets stay unaffected. Throws
    `Ap2pError.peerNotFound` if the peer has left or is unverified.
  - `room.sendJson(_:)` / `room.sendBinary(_:)` broadcast to all verified peers.
- **Verified peer public keys:** `RoomEvent.peerVerified(peerId:identity:publicKeys:delegation:)`,
  `room.peerPublicKeys(peerId:)`, and `room.peerIdentity(peerId:)` expose both
  verified `Ed25519` and `ML-DSA-65` public keys (plus root keys when delegated).
- **Direct legacy key-seed import:** `HybridIdentity.fromKeySeeds(edSeed:mldsaSeed:)`
  and `fromKeySeedsBase64Url(...)` import existing raw 32-byte `Ed25519` and
  `ML-DSA-65` seeds without HKDF derivation, preserving prior public keys and
  fingerprints byte-for-byte.
- **Persistent mailbox cursors, `(bucket, seq)` envelopes & paged replay:**
  - `pollMessages()` returns `MailboxEnvelope` values with `bucket` and decimal `seq`.
  - `exportCursorsJSON()`, `importCursorsJSON(_:)`, and `setCursor(bucket:seq:endpointIndex:)`
    persist monotonic progress across relaunches.
  - `replay(bucket:after:before:limit:endpointIndex:)` reads pages without
    advancing `poll()` cursors so callers commit positions strictly after writing
    to disk, with 128-bit decimal `gap` detection.
- **Shared token provider & `Origin` support:** `MailboxEndpoint` accepts
  `originHeader` and a shared `OpenMintMailboxTokenProvider` or
  `CustomMailboxTokenProvider` actor. Share one provider across many rooms on
  the same host to coalesce mints, refresh before expiry, and retry on HTTP 401.
- **Auto-reconnect, `wake()`, relay errors & transport events:**
  - `RoomOptions.autoReconnect` (default `true`) reconnects dropped sockets with
    exponential backoff + jitter and emits `RoomEvent.connectionStatus(...)`.
  - Call `await room.wake()` on foregrounding or network changes.
  - Relay `error` frames emit `RoomEvent.relayError(code:message:endpointIndex:)`.
  - `RoomEvent.peerTransportChanged(peerId:transport:)` and
    `room.peerTransport(peerId:)` report `.signaling`, `.relayedRtc`, or `.directRtc`.
- **Non-blocking async I/O:** WebSocket and HTTP paths use `URLSession`,
  `NWConnection`, and non-blocking `DispatchSource` I/O — open rooms do not
  park GCD worker threads.
- **Large attachments (64–256 MiB):** Do **not** raise `RoomLimits.max_assembly_bytes`
  for 64 MiB attachments. Use `room.sendBlob(_:to:)` (`BlobSender` / `BlobReceiver`,
  `kDefaultMaxStreamBlobBytes = 64 MiB`, Merkle-verified with range resume) for
  live peer-to-peer delivery, and `PinClient` (single-shot CAR up to 64 MiB or
  resumable block-by-block commits up to 256 MiB) for offline/async delivery.
- **Security & privacy defaults:** `X25519 + ML-KEM-1024`, `Ed25519 + ML-DSA-65`,
  `IpPrivacyMode.trustedDirect` (default-deny ICE IP gating), multi-endpoint
  striping, opt-in cover traffic, multi-device delegation/revocation, and
  `SFrame` media key derivation.

## Building from Source

```bash
./scripts/build-native.sh              # 5-arch XCFramework (macOS + iOS + Simulator)
./scripts/build-native.sh --host-only  # fast host-arch build for local testing
AP2P_USE_LOCAL_XCFRAMEWORK=1 AP2P_SKIP_WEBRTC=1 swift test
```

## Contributing & Security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
