# AP2P End-to-End Wire Protocol Specification (E2E v1)

This specification defines the bytes an AP2P E2E v1 client puts *inside* AP2P
Transport v1 (`signal` frames, WebRTC data channels, and offline mailbox HTTP
bodies) or over optional `libp2p` gossipsub topics.

Transport v1 itself (`/ws` framing, error codes, `/.well-known/ap2p`, TURN
credentials, and mailbox HTTP endpoints) is unchanged and specified separately.

> **Status:** Draft v1, **not** reviewed by an independent cryptographer.
> Provided **"AS IS"** without warranty of any kind under Apache License 2.0.

## 1. Notation

- `UTF8(s)`: UTF-8 bytes of string `s`.
- `b64`: standard base64 with padding (`+`, `/`, `=`).
- `b64url`: URL-safe base64 without padding (`-`, `_`).
- `a ‖ b`: byte concatenation.
- `u16be(n)`, `u32be(n)`, `u64be(n)`: unsigned big-endian integer encodings.
- Canonical JSON on the wire: compact UTF-8 JSON (no whitespace), object keys in
  the exact specified insertion order, integers without fractional parts.

## 2. `NamespaceConfig` validation

Every room, mailbox, identity, or session operation requires a caller-supplied
`NamespaceConfig`. Implementations **must** reject missing or invalid values
and **must never** supply a vendor default `namespace`.

| Field | Required | Validation | Default |
|---|---|---|---|
| `namespace` | yes | ASCII matching `^[A-Za-z0-9._/-]{1,128}$` | — |
| `channel_label` | no | Non-empty UTF-8, `1..=255` bytes | `namespace` |
| `storage_prefix` | no | Non-empty UTF-8, `1..=128` bytes (local only; never sent on the wire) | `namespace` |

## 3. Transcript hash and universal bucket padding

### 3.1 Length-prefixed transcript hash `T(parts...)`

For any sequence of byte slices `b_0, ..., b_{k-1}` (strings encoded as `UTF8(s)`):

```text
T(b_0, ..., b_{k-1}) = SHA-256( u32be(len(b_0)) ‖ b_0 ‖ ... ‖ u32be(len(b_{k-1})) ‖ b_{k-1} )
```

Inputs with `len(b_i) >= 2^32` are rejected.

### 3.2 Universal bucket padding (`pad` / `unpad`)

**Every** E2E v1 AEAD plaintext — `/ws` control JSON, room data JSON, `0x01`
binary data-channel frames, `0x02` mailbox blobs, and `0x03` session payloads —
passes through `pad()` before encryption and `unpad()` immediately after
authentication:

- `pad(data) = data ‖ 0x80 ‖ 0x00*` rounded up to the smallest bucket in:
  - `{256, 512, 1024, 2048, 4096}` bytes when `len(data) + 1 <= 4096`;
  - next multiple of `4096` bytes when `len(data) + 1 <= 65536`;
  - next multiple of `32768` bytes when `len(data) + 1 > 65536`.
- `unpad(buf)` rejects any buffer whose total length is not a valid bucket size,
  scans in constant-time-friendly fashion for the last non-zero byte, and
  requires that byte to be `0x80`.

## 4. Room secret and HKDF-SHA-256 derivations

A **room secret** is at least **16 random bytes** (**32 bytes default**),
encoded out of band as `b64url`. Shorter secrets are rejected.

```text
HKDF(info, len) = HKDF-SHA-256(ikm = secret_bytes, salt = UTF8(namespace), info = UTF8(info), L = len)
```

| Name | Formula | Output | Use |
|---|---|---|---|
| `room_id` | `b64url(HKDF("room/id/v1", 32))` | 43-char `b64url` | Signaling/relay room ID |
| `K_sig(P)` | `HKDF("room/sig/v1\|" + P, 32)` | 32 bytes | AES-256-GCM key for `/ws` unicast control envelopes from peer `P` |
| `mailbox_room_id(b)` | `b64url(HKDF("mailbox/id/v1\|" + b, 32))` | 43-char `b64url` | Time-bucketed mailbox room ID (uncorrelated from `room_id` and other buckets) |
| `K_mbx(b)` | `HKDF("mailbox/blob/v1\|" + b, 32)` | 32 bytes | AES-256-GCM key for mailbox blobs in bucket `b` |
| `pubsub_topic` | `b64url(HKDF("room/pubsub/v1", 32))` | 43-char `b64url` | Optional `libp2p` gossipsub topic |

`P` is the sender's relay peer ID: 16 random bytes as 32 lowercase hex characters.

### Mailbox rotation bucket `b`

- Default (`daily_utc`): `b = floor(unix_epoch_s / 86400)` as decimal ASCII.
  Readers poll `lookback_days = 7` (configurable, covering `[b - lookback_days, b]`)
  plus `b + 1` when within 900 seconds of UTC midnight to tolerate clock skew.
- Opt-in (`static`): `b = "static"`.

## 5. Sealed envelopes and forward-secret room Sender Keys

### 5.1 Control sealer (`/ws` unicast only)

Used exclusively for `hello`, `skey`, `offer`, `answer`, `ice`, and `restart`:

```text
conn_nonce = 16 fresh random bytes per connection / sealer instance
iv         = epoch(4 random bytes) ‖ u64be(counter, starting at 0, +1 per seal)
K_ctrl     = HKDF-SHA-256(K_sig(from), salt = conn_nonce, info = "room/ctrl-key/v1", len = 32)
```

- Counter overflow (`counter == 2^64 - 1`) fails closed.
- Plaintext is `pad(UTF8(control_json))`, sealed with AES-256-GCM under `K_ctrl`.
- AAD: `UTF8(namespace + "|sig/v1|" + room_id + "|" + from + "|" + to) ‖ conn_nonce(16)`.
- JSON wire form includes `"cn":"<b64 16B conn_nonce>"`:
  `{"v":1,"cn":"<b64 16B>","iv":"<b64 12B iv>","ct":"<b64 ct‖tag>"}` (control envelopes
  **must** carry `cn`; receivers reject control envelopes missing or malformed `cn`).
- Receivers keep a per-sender active `(conn_nonce, epoch)` pair and **64-counter sliding
  replay window** (highest seen counter + 64-bit bitmap). Up to `128` retired `(conn_nonce, epoch)`
  pairs are retained per sender (and across leave/re-add) and never accepted again.
  Replay state mutates **only** after AEAD tag verification succeeds.

### 5.2 PQ-bootstrapped room Sender Keys (`hello.rk` + `skey`)

Room application data (`msg`, `bin`, `chunk`, `ping`) never uses a static key
derived from the room secret.

1. Each connection generates an ephemeral in-memory X-Wing keypair `(rk_priv, rk_pub)`
   and announces `rk = b64url(rk_pub)` (1,216 bytes) in `hello`.
2. Each sender holds `(epoch: 4 random bytes, gen: u64 >= 1, counter: u32, ck: 32 bytes, ssk/spk: Ed25519 keypair)`.
   `gen` strictly increases (`+1`) on every rotation and is persisted as a floor across peer
   leave/re-add so replayed older `skey` frames cannot downgrade a receiver.
3. For each verified peer whose `hello.rk` is known, the sender encapsulates
   `(kem_ct, kem_ss) = XWing_encap(rk_pub)` and sends unicast over the `K_ctrl` control sealer:

```json
{"kind":"skey","epoch":"<b64 4B>","gen":1,"counter":0,"spk":"<b64url 32B>","kem_ct":"<b64 1120B>","wrapped_ck":"<b64 12B_iv‖ct‖tag>","id_sig":{"ed_sig":"<b64 64B>","mldsa_sig":"<b64 3309B>"}}
```

   - `gen` is required and must be `>= 1`; updates require `incoming.gen > current.gen`.
   - `id_sig` is included whenever the sender carries a hybrid identity (`hello.id`) and binds
     `T([UTF8(namespace), UTF8("skey-id/v1"), UTF8(room_id), UTF8(peer_id), epoch(4), u64be(gen), u32be(counter), spk_bytes(32)])`
     with both Ed25519 and ML-DSA-65. Receivers with a verified identity for the sender **must**
     verify both signatures.
   - `wrapped_ck` encrypts `ck(32B)` with AES-256-GCM under a fresh 12-byte IV, key
     `HKDF-SHA-256(kem_ss, UTF8(namespace), "room/skey-wrap/v1", 32)`, and AAD
     `UTF8(namespace + "|skey/v1|" + room_id + "|" + from + "|" + to) ‖ epoch(4) ‖ u64be(gen) ‖ u32be(counter) ‖ spk_bytes(32)`.
4. Per-message ratchet (`0 <= counter < 2^32 - 1`):

```text
mk_i     = HMAC-SHA-256(ck_i, 0x01)
ck_{i+1} = HMAC-SHA-256(ck_i, 0x02)
```

   `ck_i` and `mk_i` are zeroized immediately after use. Receivers allow forward
   skip up to `4,096` counters and cache at most `64` out-of-order `mk`s.
5. Rotation: rotate to a fresh `(epoch', 0, ck'_0, ssk'/spk')` on member leave,
   after `10,000` frames, or after `3,600` seconds (1 hour).

### 5.3 Inner sender signature and room data envelopes

```text
iv        = epoch(4) ‖ u64be(counter)
sig64     = Ed25519_sign(ssk, T([UTF8(namespace), UTF8("room/data-sig/v1"), UTF8(room_id), UTF8(from), iv, inner_bytes]))
plaintext = pad(sig64 ‖ inner_bytes)
```

Sealed with AES-256-GCM under `mk_counter` and recipient-independent AAD:

```text
UTF8(namespace + "|data/v1|" + room_id + "|" + from)
```

- **JSON envelope** (`/ws` control, `/ws` data, text data channel, `libp2p` gossipsub):
  - Control: `{"v":1,"cn":"<b64 16B>","iv":"<b64 12B iv>","ct":"<b64 ct‖tag>"}`.
  - Data: `{"v":1,"iv":"<b64 12B iv>","ct":"<b64 ct‖tag>"}` (exact keys in exact order; `v` must be integer `1`).
  For data frames, `inner_bytes = UTF8(inner_json)`.
- **Binary data-channel envelope** (raw application payload up to `16,000` bytes):
  `0x01 ‖ iv(12) ‖ ct‖tag` (minimum 285 bytes = `1 + 12 + 256 + 16`; `16,000 + 64 = 16,064` pads to `16,384`).
- **Data-channel path restriction:** only `msg`, `bin`, `chunk`, and `ping` are
  accepted on a WebRTC data channel.

### 5.4 At-rest mailbox envelope (`0x02`)

```text
0x02 ‖ random_iv(12) ‖ ct‖tag
```

Encrypted under `K_mbx(b)` over `pad(UTF8(inner_json))` (`msg` or `bin` only)
with AAD `UTF8(namespace + "|mbx/v1|" + mailbox_room_id(b))`.

### 5.5 Decrypt or drop

Every failure (bad version, malformed base64/JSON, depth `> 32`, invalid padding,
AEAD failure, invalid `sig64`, replay, disallowed path/kind) drops silently.

## 6. Membership, inner messages, chunking, and WebRTC

### 6.1 Inner messages

| `kind` | Fields | Allowed paths |
|---|---|---|
| `hello` | `rk` (`b64url` 1,216 B X-Wing pub), `id?` (`{ed_pub, mldsa_pub, ed_sig, mldsa_sig, name?, hue?, glyph?}`) | relay |
| `skey` | `epoch` (`b64` 4 B), `gen` (`u64 >= 1`), `counter` (`u32`), `spk` (`b64url` 32 B), `kem_ct` (`b64` 1,120 B), `wrapped_ck` (`b64` 60 B), `id_sig?` (`{ed_sig, mldsa_sig}`) | relay |
| `offer` | `sdp` | relay |
| `answer` | `sdp` | relay |
| `ice` | `candidate` (string or `null`), `sdpMid`, `sdpMLineIndex` | relay |
| `restart` | `ask?` (boolean; rate-limited to 1 per 30 s per peer) | relay |
| `msg` | `payload` (any JSON value) | relay, data channel, mailbox |
| `bin` | `d` (`b64` bytes) | relay, data channel, mailbox |
| `chunk` | `id` (`b64url` 8 B), `i`, `n`, `enc` (`"json"` or `"bin"`), `d` (`b64` slice) | relay, data channel |
| `ping` | — | data channel |

Peers start **unverified** on roster join (`max_unverified_peers = 1024`, `10 s`
`hello` timeout).

### 6.2 Content-hashed chunking

- Data-channel slice size: `8,192` raw bytes.
- Relay slice size: `min(32768, floor((max_frame_bytes - 512) / 1.85))`.
- Deterministic chunk ID: `id = b64url(SHA-256(UTF8(enc) ‖ u32be(n) ‖ payload)[0..8])`.
- Bounds per peer: `8` concurrent IDs, `8 MiB` in flight, `60 s` age from first slice,
  max `4,096` chunks per message, minimum `64` accounted bytes per slice, empty slices
  rejected when `n > 1`, stale assemblies expired on `push()`.
- On completion, receivers **must** recompute `chunk_id(enc, n, payload)` and drop the
  assembly if it does not match the wire `id`.
- Identical duplicate slice is ignored; conflict/overflow/hash mismatch drops the assembly
  and emits `assemblyDropped` locally (nothing sent on the wire).

### 6.3 WebRTC negotiation, `IpPrivacy`, SDP/ICE firewall, and mesh cap

- Lexicographically lower 32-hex peer ID is the offerer.
- Negotiated, ordered, reliable data channel with `id: 0` and label `config.channel_label`.
- Restart ladder: `2 s`, `5 s`, `8 s`, then wait for app wake or `restart {ask: true}`.
- `IpPrivacy` modes (default: `trusted_direct` with default-deny `allows_direct = false`):
  - `ws_only`: `/ws` relay only (zero WebRTC / UDP / STUN / TURN).
  - `turn_only`: WebRTC strictly via TURN + firewall; fails closed to `/ws` without TURN.
  - `trusted_direct` *(default)*: starts behind TURN + firewall (or `/ws` without TURN);
    recreates only the approved peer's `RTCPeerConnection` on `allows_direct(peer) == true`.
  - `direct`: full ICE for verified room members (explicit opt-in).
- Firewall rules when direct P2P is not allowed:
  1. Fail closed to `/ws` when no TURN servers are configured.
  2. Drop outbound trickle/SDP candidates that do not match the strict positional
     case-insensitive RFC 8445 syntax with `typ relay`.
  3. Zero `raddr` (`0.0.0.0` / `::`) and `rport` (`0`) and strip `network-id` / `network-cost`.
  4. Drop `a=remote-candidates:` and `a=rtcp:` lines containing `ip4`/`ip6`, normalize
     SDP `c=` and `o=` IP addresses to `0.0.0.0` / `::`, and reject non-normalizable `c=` lines.
  5. Role-gate inbound `offer` (only from offerer) and `answer` (only when offerer and WebRTC allowed).
- DTLS SDP validation (both inbound and outbound `offer`/`answer`): require valid
  `a=fingerprint:sha-256` (reject weak/missing hashes) and `a=setup:`.
- Symmetric XOR-distance `maxDirectPeers`: negotiate iff `b ∈ near(a)` and `a ∈ near(b)`.

## 7. Hybrid post-quantum identity (`Ed25519 + ML-DSA-65`) and invites

From a 32-byte `identity_seed` (`b64url`, 43 chars):

```text
ed_seed      = HKDF-SHA-256(identity_seed, UTF8(namespace), "id/ed25519/v1", 32)
mldsa65_seed = HKDF-SHA-256(identity_seed, UTF8(namespace), "id/mldsa65/v1", 32)
msg          = T([UTF8(namespace), UTF8("id/v1"), UTF8(room_id), UTF8(peer_id), rk_pub])
ed_sig       = b64(Ed25519_sign(ed_seed, msg))         # 64 bytes
mldsa_sig    = b64(MLDSA65_sign(mldsa65_seed, msg))    # 3,309 bytes (empty context)
```

Binding `rk_pub` (the sender's 1,216-byte ephemeral X-Wing key from `hello.rk`) into
`id/v1` prevents relaying or splicing another peer's `hello.id` onto a different ephemeral key.
Both signatures must verify. Machine fingerprint is lowercase hex
`SHA-256(ed_pub(32) ‖ mldsa_pub(1952))` (256-bit security — always compare the full hex
digest or 60-digit session safety number for authentication). The 4-emoji badge takes the
first **24 bits** (4 × 6-bit groups, MSB first) as a glanceable visual hint only, into
this exact 64-emoji table (preserving all 6 `U+FE0F` entries):

```text
🐢 🦊 🐼 🦁 🐸 🐙 🦉 🐝 🐬 🦄 🐞 🦋 🌵 🌲 🍁 🍄
🌻 🌙 ⭐ 🔥 🌈 ⚡ ❄️ 🌊 🍎 🍋 🍇 🍓 🥑 🌽 🥕 🍩
🍕 🥨 🧀 🍿 ☕ 🍵 🧊 🎈 🎲 🎯 🎸 🎺 🥁 🚀 🚲 ⛵
🚂 🗿 🗝️ 🔔 🧲 🧭 ⏳ 📚 🖍️ 📎 ✂️ 🔍 💎 🛡️ ⚙️ 🎁
```

Invite URL fragment encoding:
- Secret-only forms: `#<b64url(secret)>` or `#<param>=<b64url(secret)>`.
- Multi-endpoint form: `#<param_or_s>=<b64url(secret)>&e=<b64url(endpoint_0)>&e=<b64url(endpoint_1)>...`
  (default secret parameter name `s` when `param` is omitted; `param` MUST NOT be `"e"`).
  Each endpoint is a `ws://`, `wss://`, `http://`, or `https://` URL (rooms use `ws://`/`wss://`;
  mailboxes use `http://`/`https://`; cleartext `ws://`/`http://` is permitted only for `.onion`
  and loopback hosts; no userinfo, backslashes, whitespace, non-ASCII, queries, or fragments),
  `1..=512` ASCII bytes, up to 16 deduplicated endpoints, encoded with `base64url` without padding.
  Because all values stay strictly inside the URL `#fragment`, neither the room secret nor
  alternate operator endpoints are sent in HTTP request lines or `Referer` headers.
Browsers should immediately scrub the fragment via `history.replaceState`.

Note on multi-operator unlinkability: when using the same `room_id`, `mailbox_room_id`, and
`peer_id` across multiple operators, each operator observes those wire identifiers (though all
payloads remain end-to-end encrypted). Applications requiring unlinkable operator views should
use separate room secrets or Tor/proxy transport (`ws_only`).

Multi-operator striping:
- Rooms may connect `1..N` independent signaling relays with the same `(room_id, peer_id)`,
  feeding the ordered union of open endpoint rosters into `RoomEngine` and fanning out
  outbound signals. Duplicate control frames are dropped by `ReplayWindow` and duplicate
  relay data frames are dropped by `InboundSenderKey` ratchet counters.
- Mailboxes may fan out the identical encrypted `0x02` deposit blob to `1..N` independent
  mailbox servers. Readers MUST track sequence cursors per `(endpoint_id, bucket)` so
  independent operator `seq` clocks never skip messages, while sharing a single
  AEAD-verified `SHA-256(blob)[0..16]` deduplication set across all endpoints.

## 8. Post-quantum 1:1 double-ratchet sessions (`0x03`)

### 8.1 Primitives and hybrid-signed bundle

- `kx`: X25519 (32 B pub).
- `xw`: X-Wing (`draft-connolly-cfrg-xwing-kem`, ML-KEM-768 + X25519; 32 B seed, 1,216 B pub, 1,120 B ct).
- `mk`: ML-KEM-1024 (64 B seed, 1,568 B pub, 1,568 B ct).
- `id?`: optional hybrid identity `{ed_pub, mldsa_pub, ed_sig, mldsa_sig}` signing
  `T([UTF8(namespace), UTF8("session/bundle-id/v1"), kx, xw, mk])`. Both signatures must verify.

### 8.2 Key derivations

```text
hash = T([UTF8(namespace), UTF8("session/start/v1"), UTF8(context),
          kx_B, xw_B, mk_B, kx_A, xw_A, ek_pub, ct_xw, ct_mk,
          ed_pub_A, mldsa_pub_A, ed_pub_B, mldsa_pub_B])   # empty slices when id omitted

root = HKDF-SHA-256(
  ikm  = DH(kx_A, kx_B) ‖ DH(ek, kx_B) ‖ ss_xw ‖ ss_mk,
  salt = 0x00 * 32,
  info = UTF8(namespace + "|session/start/v1|") ‖ UTF8(b64(hash)),
  len  = 32
)

root'(32) ‖ chain(32) ‖ hdr_enc_key(32) ‖ hdr_tag_key(32) = HKDF-SHA-256(
  ikm  = secrets,
  salt = root,
  info = UTF8(namespace + "|session/turn/v1|") ‖ UTF8(b64(T(public_parts...))),
  len  = 128
)

key(32) ‖ nonce(12) = HKDF-SHA-256(
  ikm  = HMAC-SHA-256(chain, 0x01),
  salt = 0x00 * 32,
  info = UTF8(namespace + "|session/message/v1"),
  len  = 44
)
chain' = HMAC-SHA-256(chain, 0x02)
```

### 8.3 Sealed Start Envelope (`0x03 0x01`)

```text
0x03 ‖ 0x01 ‖ salt_pre(16) ‖ ek_pub(32) ‖ pre_tag(8) ‖ u16be(len(start_hdr_ct)) ‖ start_hdr_ct ‖ payload_ct
```

1. **Stage 1 (pre-tag):** `K_pre_B = HKDF-SHA-256(kx_B ‖ xw_B ‖ mk_B, UTF8(namespace), UTF8("session/pretag/v1|" + context), 32)`;
   `pre_tag = HMAC-SHA-256(K_pre_B, salt_pre ‖ ek_pub)[0..8]` (constant-time compare).
2. **Stage 2 (start header AEAD before PQ decapsulation):**
   `k_sh(32) ‖ n_sh(12) = HKDF-SHA-256(DH(ek, kx_B), salt_pre, UTF8(namespace + "|session/start-hdr/v1"), 44)`
   seals canonical JSON `{v:1, kx_a, xw_a, mk_a, id_a?, ct_xw, ct_mk, dh, kp, pn, n}` with
   ChaCha20-Poly1305 and AAD `UTF8(namespace + "|session/start-hdr-aad/v1|") ‖ salt_pre ‖ ek_pub ‖ pre_tag`.
3. **Stage 3 (payload AEAD):** `payload_ct = ChaCha20-Poly1305(key, nonce, pad(plaintext), aad)` with
   `aad = UTF8(namespace + "|session/aad/v1|") ‖ hash ‖ salt_pre ‖ ek_pub ‖ start_hdr_ct`.

### 8.4 Sealed Ongoing Envelope (`0x03 0x02`)

```text
0x03 ‖ 0x02 ‖ hdr_nonce(12) ‖ hdr_tag(8) ‖ u16be(len(hdr_ct)) ‖ hdr_ct ‖ payload_ct
```

- `hdr_tag = HMAC-SHA-256(hdr_tag_key, hdr_nonce)[0..8]`.
- `hdr_ct = ChaCha20-Poly1305(hdr_enc_key, hdr_nonce, UTF8(header_json), aad = UTF8(namespace + "|session/hdr/v1|") ‖ hash ‖ hdr_tag)`,
  where `header_json` is `{v:1, dh, kp, pn, n, kc?, ac?}`.
- `payload_ct = ChaCha20-Poly1305(key, nonce, pad(plaintext), aad = UTF8(namespace + "|session/aad/v1|") ‖ hash ‖ hdr_nonce ‖ hdr_ct)`.

### 8.5 Ordering, safety number, and sealed persistence

- Max forward skip: `10,000` (`256` for `0x03 0x01` start envelopes); skipped keys kept: newest `256` guaranteed, `512` total cap (oldest evicted and zeroized); recent-opened `:again` memory: `256`.
- Safety number: 12 groups of 5 decimal digits derived from `SHA-512( u32be(len(b_0)) ‖ b_0 ‖ ... )`
  over `[UTF8(namespace), UTF8("session/safety/v1"), hash, min_bundle, max_bundle]`, where each
  bundle entry hashes `kx ‖ xw ‖ mk ‖ ed_pub ‖ mldsa_pub`, taking 5-byte big-endian chunks mod `100_000`.
- Persistence: encrypted-only via `export_sealed` / `import_sealed` (`ChaCha20-Poly1305`, random 12-byte nonce,
  AAD `T([UTF8(namespace), UTF8("state/v1"), UTF8(storage_prefix), UTF8(slot_or_empty), u64be(generation)])`,
  monotonic `generation` and `save_token` anti-rollback/anti-fork checks, plus optional `slot` binding to reject
  cross-slot blob swaps).

## 9. Encrypted Merkle blob streaming (`AP2B` v1), CIDv1/CARv1, and live `AP2F` v1

Large blobs and files are encrypted client-side **before** chunking so neither
signaling relays, pinning sidekicks, nor intermediate caches see plaintext.

### 9.1 `AP2B` v1 chunk encryption and Merkle tree

- A fresh `BlobKey` holds a 32-byte ChaCha20-Poly1305 key and an 8-byte random
  `nonce_prefix` (encoded together as 40-byte `b64url` in `BlobDescriptor.key`).
- `chunk_size` must lie in `4096..=1048576` bytes (default `65536`).
- Empty blobs (`size = 0`) emit 1 empty chunk so EOF is cryptographically bound.
- For chunk index `i` (`0 <= i < count`):
  - `nonce = nonce_prefix(8) ‖ u32be(i)`
  - `aad = "ap2b-v1\0" ‖ u32be(chunk_size) ‖ u64be(total_size) ‖ u32be(i) ‖ (is_last ? 1 : 0)`
  - `ct_i = ChaCha20-Poly1305(key, nonce, plaintext_i, aad)` (length `len(plaintext_i) + 16`)
- Binary SHA-256 Merkle tree over encrypted chunks:
  - Leaf: `SHA-256(0x00 ‖ ct_i)`
  - Internal node: `SHA-256(0x01 ‖ left ‖ right)` (odd trailing node promoted, never duplicated).
  - Inclusion proofs carry up to 32 steps encoded as `is_right(1) ‖ sibling(32)`.

### 9.2 Content-addressed IPFS CIDv1 / CARv1 packing

- Every encrypted chunk block and the canonical manifest block use raw SHA-256
  CIDv1 (`0x01 0x55 0x12 0x20 ‖ sha256(block)`), encoded with multibase `b`
  lowercase RFC 4648 base32 without padding (`bafkrei...`).
- Manifest block JSON:
  `{"v":1,"chunk_size":u32,"size":u64,"merkle_root":"<b64url 32B>","chunks":["bafkrei...", ...]}`.
- Capability descriptor JSON (`BlobDescriptor`):
  `{"v":1,"cid":"bafkrei...","key":"<b64url 40B>","size":u64,"merkle_root":"<b64url 32B>","chunk_size":u32,"url"?}`.
  Untrusted wire URLs are stripped unless explicitly opted in; when permitted,
  only `https://` is accepted globally and `http://` only for `.onion` and
  loopback hosts (no userinfo, `#`, `\`, whitespace, or non-ASCII).
- CARv1 archives use canonical unsigned LEB128 varints, a deterministic DAG-CBOR
  header `{"roots":[Tag(42, 0x00 ‖ root_cid)],"version":1}`, and CID-prefixed
  blocks. Both senders and receivers **must** verify every block hashes to its
  claimed CIDv1 before storing or decrypting.

### 9.3 Live DataChannel framing (`AP2F` v1)

```text
"AP2F" ‖ 0x01 ‖ kind(1) ‖ flags(1) ‖ transfer_id(16) ‖ u32be(index) ‖ u32be(total) ‖ [target_peer(16)] ‖ body
```

- `flags`: bit `0x01` indicates a 16-byte binary `target_peer` (32 lowercase hex
  characters) precedes `body`; unknown flag bits **must** be rejected. Frames
  exchanged between identified peers **must** set flag `0x01`; both senders
  and receivers **must** drop frames missing `target_peer` or addressed to
  another peer.
- `Offer` carries a `BlobDescriptor` whose `cid` is the raw SHA-256 CIDv1 of
  the canonical `BlobManifest` JSON; receivers **must** verify this `cid` upon
  completion before accepting the assembled plaintext.

| `kind` | Name | Body |
|---|---|---|
| `0x01` | `offer` | JSON `BlobDescriptor` bytes |
| `0x02` | `range_request` | `u32be(start_chunk) ‖ u32be(end_chunk_exclusive)` |
| `0x03` | `chunk` | `u16be(proof_len) ‖ proof_steps ‖ ct_i` |
| `0x04` | `ack` | `u32be(next_contiguous_chunk)` |
| `0x05` | `complete` | empty |
| `0x06` | `cancel` | optional UTF-8 reason |

### 9.4 App-scoped pinning sidekick (`/pins/v1` and `/pin-credentials`)

- Tokens use a domain-separated HMAC-SHA256 construction isolated from mailbox
  tokens (`HMAC-SHA256(pin_secret, "ap2p-pin-token/v1|" ‖ message)` over
  `pin:<expiry>:<app_id>:<nonce>.<base64>`) so mailbox tokens cannot authorize
  pin endpoints and vice versa.
- Endpoints (behind short-lived Bearer auth on **both** reads and writes,
  origin-gated on browser calls, `announce: false` always, zero unauthenticated
  public gateway reads):
  - `GET|POST /pin-credentials`: mints a short-lived pin Bearer token when
    `open_mint` is enabled.
  - `POST /pins/v1/car`: verifies and stores an uploaded CARv1 archive.
  - `GET /pins/v1/car/<cid>`: streams a verified CARv1 archive rooted at `<cid>`.
  - `PUT|GET|HEAD /pins/v1/blocks/<cid>`: stores, reads, or checks a single
    verified raw CIDv1 block.
  - `GET|DELETE /pins/v1/pins/<cid>`: inspects or removes a pinned root for the app.
  - `/.well-known/ap2p` advertises a `pins` descriptor block when enabled.

## 10. Opt-in traffic-analysis resistance (cover chaff & timing jitter)

Traffic-analysis resistance is disabled by default and configured per room via
`RoomLimits.cover_traffic`. When enabled, `RoomEngine::on_timer_tick` emits
authenticated, bucket-padded inner chaff frames that are wire-indistinguishable
from real Sender-Key data frames (`msg`, `bin`, `chunk`).

### 10.1 Wire format and backward compatibility

- Inner Sender-Key JSON payload: `{"kind":"chaff","p":"<ASCII filler>"}`
  where the filler length is chosen so that `64 (Ed25519 sig) + len(inner) + 1`
  lands cleanly inside a target bucket from:
  `[256, 512, 1024, 2048, 4096, 8192, 12288, 16384]`.
- Sealed through `OutboundSenderKey::seal_data_json` into a canonical outer
  `JsonEnvelope` (`{"v":1,"iv":"<b64>","ct":"<b64>"}`), padded with
  `0x80 ‖ 0x00*`, encrypted with `AES-256-GCM`, and signed with the sender's
  64-byte `Ed25519` inner signature.
- Advances the Sender-Key symmetric ratchet (`counter` and `frames_sent`), so
  chaff participates normally in forward-secret `skey` epoch rotation.
- Recipients authenticate AEAD, unpad, verify the inner `Ed25519` signature,
  and silently discard `kind == "chaff"` without emitting any application
  event. Older E2E v1 peers that ignore unknown inner data kinds stay
  wire-compatible.
- Chaff is emitted **only** when at least one verified peer has received the
  current Sender-Key epoch, and is never queued in `pending_outbound`.

### 10.2 Scheduling, pacing, and anti-burst rules

- **`steady`**: fixed `interval_ms` (clamped to `100..=300_000` ms) with
  optional uniform jitter `±jitter_ms` (unbiased rejection sampling from
  `EntropySource`).
- **`poisson`** (default): shifted exponential inter-arrival times
  `100 ms + Exp(interval_ms - 100)` when `interval_ms > 100` (constant `100 ms`
  when `interval_ms == 100`), clamped at `min(8 * interval_ms, 300_000)` ms so
  short draws do not spike at the floor.
- **Traffic shaping (`shape_real_traffic`, default `true`)**: when enabled,
  outbound real data frames (including binary payloads over DataChannels, which
  are emitted as base64 JSON envelopes rather than raw `0x01` frames so DTLS
  record sizes match chaff) are held in a bounded queue (`64` messages and
  `max_assembly_bytes`; pre-chunked tails of the active message are tracked
  separately with a pinned recipient set so late joiners never receive partial
  tails, whereas whole queued messages go to whichever verified peers are ready
  when their slot fires) and released **one frame per scheduled slot**,
  replacing the chaff frame that would otherwise be emitted in that slot. Chaff
  is emitted only when the queue is empty. Queue overflow or messages whose
  estimated transfer time `(chunk_count - 1) * max(worst_interval,
  est_chunk_wire_bytes * recipient_count * 1000 / max_bytes_per_sec)` is
  `>= max_assembly_age_ms` (where `worst_interval` is `interval_ms + jitter_ms`
  for `steady` and `2 * interval_ms` for `poisson`) emit an explicit
  `EmitAssemblyDropped` event on the sender and fall through so no slot is left
  empty. If all pinned recipients depart mid-stream, remaining tails emit one
  `EmitAssemblyDropped` for that chunk ID and are discarded. Shaping limits
  steady-state throughput to roughly `1 / interval_ms` frames per second. When
  set to `false` (additive mode), real frames transmit immediately outside the
  cover schedule; additive mode does **not** hide message timing or volume.
- **Anti-burst on resume**: each `TimerTick` emits at most **one** frame
  (real or chaff), even after long timer stalls or device sleep.
- **Bandwidth cap**: `max_bytes_per_sec` (clamped to `4_096..=1_048_576` B/s,
  default `262_144` B/s, bounded to the signaling server's default 1 MiB/s
  per-connection ceiling) enforces a monotonic post-send pacing floor
  (`chaff_not_before_ms`) accounting for fan-out wire bytes across all
  recipients (adding 64 bytes per `/ws` outer signaling frame). In multi-home
  `/ws` rooms, operators should account for the endpoint fan-out multiplier
  when choosing `max_bytes_per_sec`.
- **`suppress_when_active`**: in additive mode (`shape_real_traffic: false`),
  real outbound data messages push the next chaff deadline forward without
  ever shortening an existing deadline or bypassing `chaff_not_before_ms`.
- **Recommended tick interval**: hosts query `recommended_tick_ms()` (`500` ms
  when disabled; `clamp(interval_ms / 10, 50, 1_000)` ms when enabled) while
  keeping signaling WebSocket keepalive pings on an independent 20 s interval.

### 10.3 Trade-offs and recommended pairing

- Cover chaff increases steady-state bandwidth proportionally to
  `avg_bucket_bytes / interval_ms * peer_count` (roughly 1–8 KB/s per peer at
  default settings) and accelerates `skey` rotation slightly.
- On WebRTC DataChannels, chunk slices are bounded to
  `min(relay_slice_size(max_frame_bytes), dc_slice_size())` (`<= 8_192` raw
  bytes, fitting within the `12_288`-byte bucket), and chaff targeting
  DataChannel recipients is capped at `12_288` bytes. Callers wanting
  size-distribution uniformity should choose `[min_pad_bytes, max_pad_bytes]`
  to match typical real payload buckets; frames larger than `max_pad_bytes`
  remain distinguishable by size.
- In shaping mode (`shape_real_traffic: true`), outbound latency increases by
  up to one scheduled interval (mean `interval_ms` for `poisson`,
  `interval_ms / 2` for `steady`). Hosts that tick on a coarse grid still
  introduce quantization at `recommended_tick_ms()`.
- For maximum resistance to timing and IP correlation, pair cover traffic with
  `IpPrivacy::WsOnly` and a `SOCKS5` proxy using domain addressing
  (`ATYP = 0x03`, e.g., an `.onion` or VPN/Tor relay endpoint).

## 11. Multi-device identity delegation and revocation

A user's `RootIdentity` (`Ed25519 + ML-DSA-65`) can authorize per-device
`HybridIdentity` subkeys using single-hop hybrid-signed `DelegationCert`
certificates so raw private keys never leave device custody (WebCrypto,
Keychain, KeyStore, or keyfile). Delegated identities cannot issue
sub-delegations (`max depth = 1`). Self-delegation and partial key overlap
(`root_ed_pub == device_ed_pub || root_mldsa_pub == device_mldsa_pub`) are
rejected on both issuance and verification.

### 11.1 Proof-of-possession pairing and 60-digit safety number

To prevent rogue-key and key-splitting attacks, the new device generates its
own local `HybridIdentity` and creates a `DeviceLinkRequest` (the device label
rejects ASCII/Unicode control characters and bidi/zero-width format characters
`U+200B..U+200F`, `U+2028..U+202E`, `U+2060..U+206F`, and `U+FEFF`). Root
implementations MUST obtain explicit user confirmation of the 60-digit pairing
safety number before calling `issue_delegation_cert`:

```json
{
  "v": 1,
  "device_ed_pub": "<b64url 32B>",
  "device_mldsa_pub": "<b64url 1952B>",
  "device_label": "<0..=64 UTF-8 bytes, no control/bidi/zero-width/tag chars>",
  "challenge_nonce": "<b64url 16B>",
  "pop_ed_sig": "<std-b64 64B>",
  "pop_mldsa_sig": "<std-b64 3309B>"
}
```

Both signatures cover:

```text
T([UTF8(namespace), "device-pop/v1", device_ed_pub(32), device_mldsa_pub(1952),
   UTF8(device_label), challenge_nonce(16)])
```

Root and device independently compute and compare a 60-digit pairing safety
number (12 groups of 5 decimal digits, taking 12 × 5-byte big-endian chunks
`mod 100_000`) from:

```text
T512([UTF8(namespace), "device-pair/safety/v1", root_ed_pub(32),
      root_mldsa_pub(1952), device_ed_pub(32), device_mldsa_pub(1952),
      UTF8(device_label), challenge_nonce(16)])
```

### 11.2 `DelegationCert` and capability bitmask

Capabilities are encoded as a `u32` bitmask:

- `CAP_ROOM = 0x01` (room assertions and Sender-Key signatures)
- `CAP_SESSION = 0x02` (1:1 session bundles)
- `CAP_MAILBOX = 0x04` (reserved in `v1` for application-layer authenticated mailbox payloads)
- `CAP_ALL = 0x07` (`capabilities == 0` or unknown bits are rejected)

```json
{
  "v": 1,
  "root_ed_pub": "<b64url 32B>",
  "root_mldsa_pub": "<b64url 1952B>",
  "device_ed_pub": "<b64url 32B>",
  "device_mldsa_pub": "<b64url 1952B>",
  "device_label": "<0..=64 UTF-8 bytes, no control/bidi/zero-width/tag chars>",
  "serial": 1,
  "issued_at": 1750000000,
  "expires_at": 1781536000,
  "capabilities": 7,
  "root_ed_sig": "<std-b64 64B>",
  "root_mldsa_sig": "<std-b64 3309B>"
}
```

Constraints: `v == 1`, `1 <= serial <= 9_007_199_254_740_991`, `0 < issued_at < expires_at <= 9_007_199_254_740_991` (IEEE-754 exact integer range `2^53 - 1`),
non-empty valid capabilities, no key overlap with root. Root dual-signs:

```text
T([UTF8(namespace), "delegation/v1", root_ed_pub(32), root_mldsa_pub(1952),
   device_ed_pub(32), device_mldsa_pub(1952), UTF8(device_label),
   u64be(serial), u64be(issued_at), u64be(expires_at), u32be(capabilities)])
```

The canonical 32-byte `cert_hash` hashes raw decoded bytes (including both
signature byte arrays to eliminate base64 malleability):

```text
T([UTF8(namespace), "delegation-hash/v1", root_ed_pub(32), root_mldsa_pub(1952),
   device_ed_pub(32), device_mldsa_pub(1952), UTF8(device_label),
   u64be(serial), u64be(issued_at), u64be(expires_at), u32be(capabilities),
   root_ed_sig(64), root_mldsa_sig(3309)])
```

When verifying a certificate, `required_cap` MUST be non-zero and contain only
defined capability bits (`1..=0x07`). When wall-clock enforcement is active
(`now_unix_s`), a certificate is valid iff `now_unix_s + 300 >= issued_at`
(5-minute clock-skew tolerance) and `now_unix_s < expires_at`.

### 11.3 Anti-downgrade transcript bindings

- **Standalone identities** (`delegation` omitted) preserve byte-for-byte
  existing `"id/v1"`, `"session/bundle-id/v1"`, `"session/start/v1"`, and
  `bundle_digest` transcripts.
- **Room `IdentityAssertion`**: when `delegation` is present, `CAP_ROOM` is
  required and the device dual-signs:
  `T([UTF8(namespace), "id-del/v1", UTF8(room_id), UTF8(peer_id), rk(1216), cert_hash(32)])`.
  Stripping or swapping `delegation` breaks verification. `EmitPeerVerified`
  reports the root fingerprint as `identity` and attaches `delegation` metadata
  (`root`, `device`, `device_label`, `serial`, `issued_at`, `expires_at`,
  `capabilities`). Sender-Key epoch signatures (`skey.id_sig`) are verified
  against the device subkey, and `skey` frames from expired or revoked
  delegations are rejected. `DepartedPeerFloor` pins `prior_identity` so a
  `peer_id` that previously authenticated as `Some(fp)` cannot re-verify on the
  same `peer_id` with `None` or a different identity.
- **1:1 `Session` `BundleIdentity`**: when `delegation` is present,
  `CAP_SESSION` is required and the device dual-signs:
  `T([UTF8(namespace), "session/bundle-id-del/v1", kx(32), xw(1216), mk(1568), cert_hash(32)])`.
  `SUB_START` headers allow up to `32_768` bytes (`SUB_ONGOING` headers remain
  capped at `16_384` bytes). When either party is delegated, `start_hash` uses
  `"session/start-del/v1"` committing both device keys, root keys, and
  `cert_hash`es. A delegated bundle's `bundle_digest` uses `"bundle-del/v1"`
  including root public keys and `cert_hash`, binding the delegation into the
  60-digit `Session::safety_number()`.

### 11.4 Monotonic revocation tombstones and propagation

```json
{
  "v": 1,
  "root_ed_pub": "<b64url 32B>",
  "root_mldsa_pub": "<b64url 1952B>",
  "rev_seq": 1,
  "issued_at": 1750003600,
  "revoked_device_hex": "<optional 64-char lowercase hex != root_fp>",
  "revoked_serial": 1,
  "min_valid_serial": 1,
  "root_ed_sig": "<std-b64 64B>",
  "root_mldsa_sig": "<std-b64 3309B>"
}
```

Constraints: `v == 1`, `1 <= rev_seq <= 9_007_199_254_740_991`, `0 < issued_at <= 9_007_199_254_740_991`, `1 <= min_valid_serial <= 9_007_199_254_740_991`,
`revoked_serial` (if present) in `1..=9_007_199_254_740_991`, `revoked_device_hex` (if present) is
64-char lowercase hex distinct from `root_fp.hex`, and at least one revocation
effect is present (no-op tombstones are rejected). Root dual-signs:

```text
T([UTF8(namespace), "revocation/v1", root_ed_pub(32), root_mldsa_pub(1952),
   u64be(rev_seq), u64be(issued_at), revoked_device_bytes(32 or 0),
   u64be(revoked_serial_or_0), u64be(min_valid_serial)])
```

`RevocationStore` invariants:

- **Monotonicity**: `min_valid_serial = max(existing, incoming)`; older or
  replayed tombstones can never lower `min_valid_serial` or un-revoke a device
  or serial.
- **Flood resistance**: stored revocation entries are never evicted to admit
  unknown or new roots (`pinned_roots <= 256`, `auto_pinned_roots <= 256`,
  unpinned entries `<= 1_024`, unpinned `known_roots <= 1_024`, global
  compacted tombstones `<= 2_048`, unpinned compacted tombstones `<= 1_024`,
  max serialized store JSON `16 MiB`). When a `RoomEngine` is configured with
  a local root identity it tracks that root in a dedicated serialized
  `local_root` slot outside both `pinned_roots` and `auto_pinned_roots`,
  preserving all `256` user `pinned_roots` slots and protecting it from
  auto-pin ring rollover and reloads. Room auto-ingestion accepts tombstones
  only for tracked roots (`pinned_roots`, `local_root`, `auto_pinned_roots`,
  active connected peer roots, observed local or verified peer roots in
  `known_roots`, or roots already holding revocation state), dropping unknown
  roots silently without storing or emitting events; mailbox auto-ingestion
  uses the same tracked-root filter. Only empty `known_roots` tracking
  placeholders (holding zero revocation state) may be evicted when
  `known_roots` is full; a delegated or bare-root `hello` is refused if its
  root cannot be tracked. When `MAX_VERIFIED_PEERS` (`256`) is reached, only a
  verified `hello` whose root is user-pinned, `local_root`, or matches
  `expected_identity` may displace a verified anonymous peer (or an unpinned
  non-expected peer if none is anonymous), rotating `OutboundSenderKey`.
  Evicting a verified room peer adds its root to the separate evictable
  `auto_pinned_roots` ring (protecting tracking placeholders only; never
  consuming user `pinned_roots` or the pinned tombstone reserve). Unpinned
  roots (including `auto_pinned_roots`) retain up to `16` compacted tombstones
  each (plus one pure floor-raise witness with `revoked_device_hex == null`
  and `revoked_serial == null`) within the `1_024`-tombstone unpinned budget
  (reserving `1_024` global slots exclusively for user `pinned_roots` and
  `local_root`). When a verified tombstone for an entry within `1_024` unpinned
  roots cannot fit the per-root or unpinned tombstone budget, that root fails
  closed permanently (`device_saturated = true` with `0` witness tombstones,
  consuming no pinned reserve) rather than dropping the revocation. While the
  `1_024`-entry unpinned cap is full, delegated peer `hello`s, ongoing room
  and session delegation checks, and delegated certification checks against the
  store fail closed unless the root is user-pinned, `local_root`, or already
  holds a durable revocation entry, preventing unrecordable delegations from
  being accepted or remaining active while the cap is full or while present in
  the overflow ring; `sync_from_revocations` also evicts live peers and fails
  closed on local delegations matching revocations in the source store even
  when an unpinned entry could not be merged. Only a `1_025`th distinct
  unpinned root returns
  `PayloadTooLarge` (also remembered in `RoomEngine`'s bounded `256`-entry
  in-memory overflow ring while evicting matching connected peers and failing
  closed on affected local delegations). Compactions, pure floor raises, and
  equal-size replacements never fail per-root caps. User-pinned roots and
  `local_root` retain up to `256` individual revoked devices and `256`
  individual revoked serials (pruning serials `< min_valid_serial`);
  `min_valid_serial` raises are always applied first. Exceeding the device cap
  marks the root permanently `device_saturated` (fail-closed); exceeding the
  serial cap marks it `serial_saturated` until `min_valid_serial` advances past
  the highest overflowed serial. Serialization (`to_json`/`from_json`) is
  order-independent, bounds reloaded tombstones and zero-witness saturation
  entries by `<= 2_048`, and guarantees `unpin_root` and `local_root` changes
  always produce a reloadable store.
- **Room propagation**: inner Sender-Key JSON `{"kind":"revoke","tombstone":...}`
  (unchunked or JSON-chunked). When a verified tombstone mutates state,
  `RoomEngine` emits `EmitIdentityRevoked`, marks local delegation inactive if
  affected, evicts matching connected peers (emitting `EmitPeerLeft` and
  recording `DepartedPeerFloor`), and rotates `OutboundSenderKey` strictly when
  at least one verified peer is evicted.
- **Mailbox propagation**: `0x02` mailbox blobs accept `kind == "revoke"` only
  when `tombstone` passes `verify_revocation_tombstone` on both seal and open.

## 12. Post-Quantum E2E Real-Time Media (`SFrame` / Encoded Transform)

### 12.1 Scope & security model

Real-time audio, video, and screen-share frames are encrypted end-to-end above
WebRTC DTLS/SRTP using an RFC 9605-compatible `SFrame` transform
(`AES_256_GCM_SHA512_128`, cipher suite `0x0005`). Frame keys derive from each
sender's post-quantum `SenderKey` epoch (wrapped with X-Wing), so relays, SFUs,
and TURN servers cannot decrypt encoded media frames.

Consistent with RFC 9605 §9, `SFrame` provides symmetric AEAD authentication
among verified members of the room who possess the sender's current epoch key;
it does not provide non-repudiation across room members.

### 12.2 `SenderKey` media branch & epoch key derivation

From each `SenderKey` epoch's initial chain key `ck_0` (at `counter == 0`):

```text
media_epoch_secret = HMAC-SHA256(ck_0, 0x03)
```

- Labels `0x01` (chat message key) and `0x02` (next chat chain key) are
  unchanged.
- Receivers MUST derive `media_epoch_secret` strictly when `skey.counter == 0`.
  Late-joining receivers accepting a mid-epoch `skey` (`counter > 0`) MUST set
  `media_secret = None` so they cannot decrypt prior media from that epoch.
- When `media_enabled` is active and a verified peer joins while the local
  `OutboundSenderKey.counter > 0` or the current epoch's media key has already
  been exported, the sender rotates to a fresh `counter == 0` epoch before
  distributing the key.
- Re-enabling media (`enable_media(true)`) after a media key has already been
  exported for the current epoch MUST rotate to a fresh epoch so newly created
  senders never reuse `(key, nonce)` pairs.

Given a member's commitment:

```text
member_commit = T([
  "room/member-bind/v1",
  UTF8(peer_id),
  rk(1216),
  tag(1: 0x01 with identity | 0x00 anonymous),
  root_fp_bytes(32 or 0),
  device_ed_pub(32 or 0),
  device_mldsa_pub(1952 or 0),
  cert_hash(32 or 0)
])
```

The per-sender media epoch root ratchet key is derived as:

```text
info = T([
  UTF8(namespace),
  "room/sframe-media/v1",
  UTF8(room_id),
  UTF8(sender_peer_id),
  epoch(4),
  u64be(gen),
  spk(32),
  member_commit(32)
])
ratchet_key_0 = HKDF-SHA256-32(IKM=media_epoch_secret, salt=UTF8(namespace), info=info)
```

### 12.3 Per-sender ratcheting, `KID` layout & RFC 9605 key schedule

Each 64-bit `KID` packs:

```text
kid = (u32be(epoch) << 32) | (ratchet_step_24bit << 8) | stream_slot_8bit
```

where `0 <= ratchet_step <= 0x00ff_ffff` and `stream_slot` identifies an
independent track stream (e.g., audio, video, screen-share). Across JSON and
host boundaries, `kid` and `ctr` are exchanged as hexadecimal strings to avoid
IEEE-754 precision loss above `2^53 - 1`.

Ratchet steps evolve via HMAC-SHA-256:

```text
base_key_s     = HMAC-SHA256(ratchet_key_s, 0x11)
ratchet_key_{s+1} = HMAC-SHA256(ratchet_key_s, 0x12)
```

For each `(base_key_s, kid)` pair, RFC 9605 `AES_256_GCM_SHA512_128` (`0x0005`)
derives:

```text
PRK       = HKDF-Extract-SHA512(salt="", IKM=base_key_s)
sframe_key = HKDF-Expand-SHA512(PRK, "SFrame 1.0 Secret key "  || u64be(kid) || u16be(0x0005), 32)
sframe_salt = HKDF-Expand-SHA512(PRK, "SFrame 1.0 Secret salt " || u64be(kid) || u16be(0x0005), 12)
nonce     = sframe_salt XOR (0x00000000 || u64be(ctr))
```

### 12.4 Canonical header, frame format & bounds

The header byte `b0` follows RFC 9605 §4.3:

```text
b0 = (X << 7) | (K << 4) | (Y << 3) | C
```

- When `val < 8`: inline mode (`flag = 0`, `field = val`, 0 extra bytes).
- When `val >= 8`: extended mode (`flag = 1`, `len = field + 1` in `1..=8`
  bytes, big-endian unsigned integer with no leading zero bytes).
- Decoders MUST reject truncated headers and non-minimal encodings (`flag == 1`
  with `val < 8` or `first_byte == 0`).

Protected frame layout:

```text
frame = prefix(0..=32) || sframe_header(1..=17) || AES-256-GCM(key, nonce, AAD, payload)
AAD   = sframe_header || metadata                                   (when prefix is empty)
AAD   = sframe_header || metadata || prefix || u8(prefix_len)       (when 1 <= prefix_len <= 32)
```

When `unencrypted_prefix_bytes == 0`, `prefix` is empty and `AAD` matches RFC
9605 §4.4.3 (`sframe_header || metadata`) byte-for-byte. When
`unencrypted_prefix_bytes > 0`, appending `prefix || u8(prefix_len)` prevents
boundary shifting between variable-length `metadata` and `prefix`, and both
sender and receiver require a non-empty encrypted payload (`payload.len() > 0`).

Resource and replay bounds:

- `MAX_MEDIA_FRAME_BYTES = 4 MiB`
- `MAX_UNENCRYPTED_PREFIX_BYTES = 32`
- `MAX_MEDIA_RATCHET_SKIP = 32`
- `MAX_RETAINED_MEDIA_STEPS = 4` (per stream slot)
- `MAX_ACTIVE_STREAM_SLOTS = 8` (per epoch)
- `MEDIA_REPLAY_WINDOW = 512` (per step window, committed strictly post-AEAD)
- `MEDIA_AUTO_RATCHET_CTR = 2^32`
- `MEDIA_PRIOR_EPOCH_GRACE_MS = 5_000`, `MEDIA_PRIOR_EPOCH_MAX_FRAMES = 256`
- `MAX_RETIRED_MEDIA_EPOCHS = 32`

All unauthenticated frames MUST leave receiver slot allocation, ratchet state,
replay bitmaps, and prior-epoch frame counters unmodified.

### 12.5 Epoch invalidation & 60-digit safety numbers

- **Peer leave, revocation, delegation expiry, or capacity eviction**:
  `RoomEngine` emits `EmitMediaEpochChanged` with `purge_prior = true` on the
  local sender and marks outbound `skey.purge_prior = true` and remaining peers'
  `pending_media_purge = true`. Inbound `skey` updates carrying `purge_prior =
  true` (or arriving while `pending_media_purge` is set) emit
  `EmitMediaEpochChanged` with `purge_prior = true`. Receivers MUST wipe any
  retained prior-epoch grace window immediately.
- **Scheduled rotation, `enable_media`, `rotate_media_epoch`, or late join**:
  `RoomEngine` emits `EmitMediaEpochChanged` with `purge_prior = false`,
  allowing receivers a bounded `5_000 ms` / `256`-frame grace window for
  in-flight packets from the immediately preceding epoch.
- **Pairwise safety number** (12 × 5 decimal digits; only when both peers have
  valid, non-expired, unrevoked hybrid identities):
  `transcript_hash_512([UTF8(namespace), "room/peer-safety/v1", UTF8(room_id), min(c_a, c_b), max(c_a, c_b)])`.
- **Group safety number** (12 × 5 decimal digits; only when local peer and all
  `>= 1` verified peers have valid, non-expired, unrevoked hybrid identities):
  `transcript_hash_512([UTF8(namespace), "room/group-safety/v1", UTF8(room_id), u32be(k), sorted_concat(c_0..c_{k-1})])`.

### 12.6 WebRTC transport & fail-closed encoded transforms

- Media `RTCPeerConnection`s MUST enforce `RoomEngine::peer_media_rtc_policy`
  (`allowed = false` in `ws_only`, when local/remote delegation is invalid, or
  in `trusted_direct` without TURN for untrusted peers).
- Media WebRTC signaling (`offer`, `answer`, `ice`) MUST be sent pairwise via
  the room's per-peer control channel (`SendMediaSignal` / `EmitMediaSignal`),
  never broadcast over the room Sender Key, so untrusted members cannot observe
  candidates or SDP intended for trusted peers.
- Every outbound and inbound media SDP and ICE candidate MUST pass through
  `sanitize_and_validate_sdp` and `scrub_ice_candidate` with
  `allow_direct = !policy.relay_only`.
- When direct trust is revoked (`direct_policy_changed` with
  `allow_direct = false`), direct media connections MUST be torn down
  immediately and renegotiated over TURN only if permitted.
- Browser implementations attach `RTCRtpScriptTransform` backed by a dedicated
  Web Worker (falling back to legacy `createEncodedStreams` where needed),
  importing frame keys as non-extractable WebCrypto `CryptoKey`s and zeroing
  raw key bytes immediately. If neither encoded-transform API is available, or
  while unkeyed/cleared, media MUST fail closed (refuse setup or drop frames).

## 13. Pairwise direct Sender Keys (`dskey`) & legacy key-seed import

### 13.1 Pairwise unicast data (`kind: "dskey"`, binary prefix `0x03`)

To send application JSON or binary frames to a single verified peer `to`
without delivering plaintext to other room members and without advancing the
shared group Sender Key ratchet, senders maintain an independent per-peer
`OutboundSenderKey` / `InboundSenderKey` pair:

- **Control encapsulation (`kind: "dskey"`):** Sent inside a `/ws` unicast
  control envelope to `to` using X-Wing encapsulation to `to`'s `hello.rk` with
  domain-separated wrap key info `"room/dskey-wrap/v1"` and AAD
  `UTF8(namespace) ‖ "|dskey/v1|" ‖ room_id ‖ "|" ‖ from ‖ "|" ‖ to ‖ epoch(4) ‖ u64be(gen) ‖ u32be(counter) ‖ spk(32)`.
- **Identity binding (`id_sig`):** When the sender holds a hybrid identity,
  `dskey.id_sig` signs
  `T(namespace, "dskey-id/v1", room_id, from, to, epoch, u64be(gen), u32be(counter), spk)`.
  Receivers enforce strictly monotonic `gen`, retired-epoch rejection, and
  departed-peer anti-replay floors identically to `skey`. Senders MUST keep
  outbound `dskey` generation numbers strictly monotonic across peer departures
  and reconnects (e.g., via an engine-global counter) so rejoined peers do not
  reject fresh `dskey` envelopes against their retained `min_dskey_gen` floor.
- **Direct data AAD & inner signature:**
  - `direct_data_aad = UTF8(namespace) ‖ "|ddata/v1|" ‖ room_id ‖ "|" ‖ from ‖ "|" ‖ to`
  - `direct_data_sig_digest = T(namespace, "room/ddata-sig/v1", room_id, from, to, iv(12), inner_bytes)`
- **Binary framing:** Unchunked direct binary DataChannel frames (`<= 16,000`
  bytes) use prefix byte `0x03` (`0x03 ‖ iv(12) ‖ ct ‖ tag(16)`), distinguishing
  them from group `0x01` frames and `0x02` mailbox blobs. Larger payloads and
  relayed direct frames reuse chunking over a dedicated per-peer direct
  reassembler so chunk IDs cannot collide with group streams.

### 13.2 Direct identity key-seed import

`HybridIdentity::from_key_seeds(ed_seed, mldsa_seed)` accepts pre-existing raw
32-byte `Ed25519` and `ML-DSA-65` private key seeds directly (without HKDF
domain derivation), rejecting all-zero seeds, enabling migrations from prior
single-key or dual-key identities without changing public keys or fingerprints.
Because raw seeds bypass namespace derivation, reusing the same seeds across
multiple namespaces produces identical, linkable public keys.

