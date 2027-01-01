import XCTest
import Foundation
import Ap2pFfi
@testable import Ap2p

private func loadVector(_ name: String) throws -> [String: Any] {
    let here = URL(fileURLWithPath: #filePath)
    let pkgRoot = here
        .deletingLastPathComponent() // Ap2pTests
        .deletingLastPathComponent() // Tests
        .deletingLastPathComponent() // ap2p-swift
    let local = pkgRoot.appendingPathComponent("spec/vectors/\(name)")
    let path = FileManager.default.fileExists(atPath: local.path)
        ? local
        : pkgRoot
            .deletingLastPathComponent() // sdks
            .deletingLastPathComponent() // ap2p-dev
            .appendingPathComponent("spec/vectors/\(name)")
    let data = try Data(contentsOf: path)
    return try JSONSerialization.jsonObject(with: data) as! [String: Any]
}

private func hexBytes(_ hex: String) -> Data {
    var out = Data(capacity: hex.count / 2)
    var i = hex.startIndex
    while i < hex.endIndex {
        let j = hex.index(i, offsetBy: 2)
        out.append(UInt8(hex[i..<j], radix: 16)!)
        i = j
    }
    return out
}

private func toHex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

private func b64(_ s: String) -> Data { Data(base64Encoded: s)! }
private func b64u(_ s: String) -> Data { base64UrlDecode(s)! }

final class VectorsTests: XCTestCase {
    func testPqCryptoKitVectors() throws {
        let v = try loadVector("pq-cryptokit.json")
        XCTAssertEqual(try ffiXwingPublic(seed: b64(v["xwing_seed"] as! String)), b64(v["xwing_pub"] as! String))
        XCTAssertEqual(try ffiXwingDecaps(seed: b64(v["xwing_seed"] as! String), ct: b64(v["xwing_ct"] as! String)), b64(v["xwing_ss"] as! String))
        XCTAssertEqual(try ffiMlkem1024Public(seed: b64(v["mlkem1024_seed"] as! String)), b64(v["mlkem1024_pub"] as! String))
        XCTAssertEqual(try ffiMlkem1024Decaps(seed: b64(v["mlkem1024_seed"] as! String), ct: b64(v["mlkem1024_ct"] as! String)), b64(v["mlkem1024_ss"] as! String))
    }

    func testPaddingVectors() throws {
        let v = try loadVector("padding.json")
        for c in v["cases"] as! [[String: Any]] {
            let inputLen = c["input_len"] as! Int
            XCTAssertEqual(ffiPaddedLength(inputLen: UInt64(inputLen)), UInt64(c["padded_len"] as! Int))
            if let sample = c["sample_hex"] as? String {
                let raw = Data((0..<inputLen).map { UInt8((0x31 + $0) & 0xff) })
                let expected = hexBytes(sample)
                XCTAssertEqual(toHex(ffiPad(data: raw)), sample)
                XCTAssertEqual(ffiUnpad(buf: expected), raw)
            }
        }
        for n in v["invalid_lengths"] as! [Int] {
            XCTAssertNil(ffiUnpad(buf: Data(repeating: 0x80, count: n)))
        }
    }

    func testRoomDerivationsAndReplay() throws {
        let v = try loadVector("room.json")
        let secret = try RoomSecret.fromBase64Url(v["secret_b64url"] as! String)
        let peerA = v["peer_a"] as! String
        var ids = Set<String>()
        for d in v["derivations"] as! [[String: Any]] {
            let cfg = try NamespaceConfig(namespace: d["namespace"] as! String)
            let rid = try deriveRoomId(secret: secret, config: cfg)
            XCTAssertEqual(rid, d["room_id"] as! String)
            XCTAssertEqual(try ffiDerivePubsubTopic(secret: secret.raw, cfg: cfg.raw), d["pubsub_topic"] as! String)
            XCTAssertEqual(try ffiDeriveMailboxRoomId(secret: secret.raw, cfg: cfg.raw, bucket: "static"), d["mailbox_room_id_static"] as! String)
            XCTAssertEqual(toHex(try ffiDeriveSigKey(secret: secret.raw, cfg: cfg.raw, peerId: peerA)), d["k_sig_a_hex"] as! String)
            ids.insert(rid)
        }
        XCTAssertEqual(ids.count, (v["derivations"] as! [[String: Any]]).count)

        let c = v["control"] as! [String: Any]
        let cfg = try NamespaceConfig(namespace: c["namespace"] as! String)
        let kSig = try ffiDeriveSigKey(secret: secret.raw, cfg: cfg.raw, peerId: c["from"] as! String)
        let rw = FfiReplayWindow()
        let o1 = try rw.openControl(cfg: cfg.raw, roomId: c["room_id"] as! String, from: c["from"] as! String, to: c["to"] as! String, kSig: kSig, envelopeJson: c["hello_envelope"] as! String, maxJsonDepth: 32)
        XCTAssertNotNil(o1)
        XCTAssertNil(try rw.openControl(cfg: cfg.raw, roomId: c["room_id"] as! String, from: c["from"] as! String, to: c["to"] as! String, kSig: kSig, envelopeJson: c["hello_envelope"] as! String, maxJsonDepth: 32))
        let o2 = try rw.openControl(cfg: cfg.raw, roomId: c["room_id"] as! String, from: c["from"] as! String, to: c["to"] as! String, kSig: kSig, envelopeJson: c["restart_envelope"] as! String, maxJsonDepth: 32)
        XCTAssertNotNil(o2)
    }

    func testSenderKeysVectors() throws {
        let v = try loadVector("sender-keys.json")
        let cfg = try NamespaceConfig(namespace: v["namespace"] as! String)
        let kem = try FfiEphemeralRoomKem.fromSeed(seed: b64u(v["receiver_rk_seed_b64url"] as! String))
        let skeyStr = String(decoding: try JSONSerialization.data(withJSONObject: v["skey"]!), as: UTF8.self)
        let rx = try FfiInboundSenderKey.unwrapSkey(cfg: cfg.raw, roomId: v["room_id"] as! String, from: v["from"] as! String, to: v["to"] as! String, ourKem: kem, skeyJson: skeyStr)
        XCTAssertEqual(String(decoding: try rx.openDataJson(cfg: cfg.raw, roomId: v["room_id"] as! String, from: v["from"] as! String, envelopeJson: v["msg0_envelope"] as! String)!, as: UTF8.self), v["msg0_plaintext"] as! String)
        XCTAssertEqual(String(decoding: try rx.openDataJson(cfg: cfg.raw, roomId: v["room_id"] as! String, from: v["from"] as! String, envelopeJson: v["msg3_envelope"] as! String)!, as: UTF8.self), v["msg3_plaintext"] as! String)
        XCTAssertEqual(String(decoding: try rx.openDataJson(cfg: cfg.raw, roomId: v["room_id"] as! String, from: v["from"] as! String, envelopeJson: v["msg1_envelope"] as! String)!, as: UTF8.self), v["msg1_plaintext"] as! String)
        XCTAssertNil(try rx.openDataJson(cfg: cfg.raw, roomId: v["room_id"] as! String, from: v["from"] as! String, envelopeJson: v["msg1_envelope"] as! String))
        XCTAssertEqual(toHex(try rx.openDataBinary(cfg: cfg.raw, roomId: v["room_id"] as! String, from: v["from"] as! String, frame: hexBytes(v["bin_envelope_hex"] as! String))!), v["bin_plaintext_hex"] as! String)
        let lateStr = String(decoding: try JSONSerialization.data(withJSONObject: v["late_skey"]!), as: UTF8.self)
        let late = try FfiInboundSenderKey.unwrapSkey(cfg: cfg.raw, roomId: v["room_id"] as! String, from: v["from"] as! String, to: v["to"] as! String, ourKem: kem, skeyJson: lateStr)
        XCTAssertNil(try late.openDataJson(cfg: cfg.raw, roomId: v["room_id"] as! String, from: v["from"] as! String, envelopeJson: v["msg0_envelope"] as! String))
    }

    func testMailboxRotationVectors() throws {
        let v = try loadVector("mailbox-rotation.json")
        let cfg = try NamespaceConfig(namespace: v["namespace"] as! String)
        let secret = try RoomSecret.fromBase64Url(v["secret_b64url"] as! String)
        let midday = UInt64(v["midday_unix_s"] as! Int)
        let nearMid = UInt64(v["near_midnight_unix_s"] as! Int)
        XCTAssertEqual(try ffiMailboxBucketForWrite(unixEpochS: midday, mode: "daily_utc", lookbackDays: 3), v["daily_bucket"] as! String)
        let mr = try JSONSerialization.jsonObject(with: Data(try ffiMailboxBucketsForReadJson(unixEpochS: midday, mode: "daily_utc", lookbackDays: 3).utf8)) as! [String]
        XCTAssertEqual(mr, v["midday_read_buckets"] as! [String])
        let nr = try JSONSerialization.jsonObject(with: Data(try ffiMailboxBucketsForReadJson(unixEpochS: nearMid, mode: "daily_utc", lookbackDays: 2).utf8)) as! [String]
        XCTAssertEqual(nr, v["midnight_read_buckets"] as! [String])
        let bucket = v["daily_bucket"] as! String
        XCTAssertEqual(try ffiDeriveMailboxRoomId(secret: secret.raw, cfg: cfg.raw, bucket: bucket), v["daily_mailbox_room_id"] as! String)
        XCTAssertEqual(try ffiDeriveMailboxRoomId(secret: secret.raw, cfg: cfg.raw, bucket: "static"), v["static_mailbox_room_id"] as! String)
        let kMbx = try ffiDeriveMailboxKey(secret: secret.raw, cfg: cfg.raw, bucket: bucket)
        let blob = try ffiSealMailboxBlob(cfg: cfg.raw, mailboxRoomId: v["daily_mailbox_room_id"] as! String, kMbx: kMbx, randomIv: hexBytes(v["iv_hex"] as! String), innerJson: v["inner_json"] as! String)
        XCTAssertEqual(toHex(blob), v["blob_hex"] as! String)
        let opened = try ffiOpenMailboxBlob(cfg: cfg.raw, mailboxRoomId: v["daily_mailbox_room_id"] as! String, kMbx: kMbx, blob: blob, maxJsonDepth: 32)
        XCTAssertNotNil(opened)
    }

    func testIdentityAndInviteVectors() throws {
        let v = try loadVector("identity.json")
        let cfg = try NamespaceConfig(namespace: v["namespace"] as! String)
        let e64 = try JSONSerialization.jsonObject(with: Data(ffiEmoji64Json().utf8)) as! [String]
        XCTAssertEqual(e64, v["emoji64"] as! [String])
        let id = try HybridIdentity.fromSeedBase64Url(v["identity_seed_b64url"] as! String, config: cfg)
        let fp = try id.fingerprint()
        XCTAssertEqual(fp.hex, v["fingerprint_hex"] as! String)
        XCTAssertEqual(fp.emoji, v["fingerprint_emoji"] as! String)
        let aObj = v["assertion"] as! [String: String]
        let aStr = String(decoding: try JSONSerialization.data(withJSONObject: aObj), as: UTF8.self)
        let rkB64 = v["rk_b64url"] as! String
        XCTAssertNotNil(try ffiVerifyIdentityAssertion(cfg: cfg.raw, roomId: v["room_id"] as! String, peerId: v["peer_id"] as! String, rkB64url: rkB64, assertionJson: aStr))
        var bad = aObj
        bad["mldsa_sig"] = "AAAA" + String(aObj["mldsa_sig"]!.dropFirst(4))
        let badStr = String(decoding: try JSONSerialization.data(withJSONObject: bad), as: UTF8.self)
        XCTAssertNil(try ffiVerifyIdentityAssertion(cfg: cfg.raw, roomId: v["room_id"] as! String, peerId: v["peer_id"] as! String, rkB64url: rkB64, assertionJson: badStr))

        let sec = try RoomSecret.fromBase64Url(v["invite_secret_b64url"] as! String)
        XCTAssertEqual(try encodeInviteFragment(secret: sec), v["invite_bare"] as! String)
        XCTAssertEqual(try encodeInviteFragment(secret: sec, param: "k"), v["invite_named_k"] as! String)
        XCTAssertEqual(try parseInviteFragment(v["invite_named_k"] as! String, param: "k")?.toBase64Url(), (v["invite_secret_b64url"] as? String))
    }

    func testChunkingVectors() throws {
        let v = try loadVector("chunking.json")
        let plen = v["payload_len"] as! Int
        let payload = Data((0..<plen).map { UInt8($0 % 251) })
        let cs = try ffiSplitIntoChunksJson(enc: v["enc"] as! String, payload: payload, sliceSize: UInt64(v["slice_size"] as! Int))
        let chunks = try JSONSerialization.jsonObject(with: Data(cs.utf8)) as! [[String: Any]]
        XCTAssertEqual(chunks.count, v["chunk_count"] as! Int)
        XCTAssertEqual(chunks[0]["id"] as! String, v["chunk0_id"] as! String)
        XCTAssertEqual((chunks[0]["d"] as! String).count, v["chunk0_d_len"] as! Int)
        XCTAssertEqual(chunks.last!["i"] as! Int, v["last_chunk_i"] as! Int)

        let re = FfiChunkReassembler(maxConcurrent: 8, maxBytes: 8 * 1024 * 1024, maxAgeMs: 60_000)
        func push(_ now: UInt64, _ obj: [String: Any]) throws -> [String: Any] {
            let s = String(decoding: try JSONSerialization.data(withJSONObject: obj), as: UTF8.self)
            let out = try re.pushJson(nowMs: now, chunkJson: s)
            return try JSONSerialization.jsonObject(with: Data(out.utf8)) as! [String: Any]
        }
        XCTAssertEqual(try push(1000, chunks[2])["status"] as! String, "pending")
        XCTAssertEqual(try push(1001, chunks[2])["status"] as! String, "duplicate")
        XCTAssertEqual(try push(1002, chunks[0])["status"] as! String, "pending")
        let done = try push(1003, chunks[1])
        XCTAssertEqual(done["status"] as! String, "complete")
        XCTAssertEqual(done["id"] as! String, v["chunk_id"] as! String)
        XCTAssertEqual(b64(done["payload_b64"] as! String), payload)
        _ = try push(1010, chunks[0])
        var bad = chunks[0]; bad["d"] = Data("conflict".utf8).base64EncodedString()
        let drop = try push(1011, bad)
        XCTAssertEqual(drop["status"] as! String, "dropped")
        XCTAssertEqual(drop["reason"] as! String, "conflict")
    }

    func testIpPrivacyVectors() throws {
        let v = try loadVector("ip-privacy.json")
        let c = v["candidates"] as! [String: Any]
        XCTAssertEqual(scrubIceCandidate("candidate:1 1 udp 2122260223 192.168.1.42 54321 typ host", allowDirect: false) == nil, c["host_v4_dropped"] as! Bool)
        XCTAssertEqual(scrubIceCandidate("candidate:2 1 udp 1686052607 203.0.113.9 54322 typ srflx raddr 192.168.1.42 rport 54321", allowDirect: false) == nil, c["srflx_v4_dropped"] as! Bool)
        XCTAssertEqual(scrubIceCandidate(c["relay_v4_in"] as! String, allowDirect: false), c["relay_v4_out"] as? String)
        XCTAssertEqual(scrubIceCandidate(c["relay_v6_in"] as! String, allowDirect: false), c["relay_v6_out"] as? String)
        let sdp = v["sdp"] as! [String: Any]
        XCTAssertEqual(sanitizeAndValidateSdp(sdp["raw"] as! String, allowDirect: false), sdp["sanitized_relay_only"] as? String)
        XCTAssertEqual(sanitizeAndValidateSdp((sdp["raw"] as! String).replacingOccurrences(of: "a=fingerprint:sha-256", with: "a=fingerprint:sha-1"), allowDirect: false) == nil, sdp["weak_hash_rejected"] as! Bool)
        let m = v["mesh"] as! [String: Any]
        let mems = String(decoding: try JSONSerialization.data(withJSONObject: m["members"]!), as: UTF8.self)
        let maxD = UInt32(m["max_direct_peers"] as! Int)
        let arr = m["members"] as! [String]
        XCTAssertEqual(try ffiAllowsDirectInMesh(a: arr[0], b: arr[1], verifiedMembersJson: mems, maxDirectPeers: maxD), m["pair_0_1_allowed"] as! Bool)
        XCTAssertEqual(try ffiAllowsDirectInMesh(a: arr[0], b: arr[2], verifiedMembersJson: mems, maxDirectPeers: maxD), m["pair_0_2_allowed"] as! Bool)
    }

    func testSessionSealedVectors() throws {
        let v = try loadVector("session.json")
        let cfg = try NamespaceConfig(namespace: v["namespace"] as! String)
        let bobBundle = try PrivateBundle.fromSeeds(kx: b64u(v["bob_kx_seed_b64url"] as! String), xw: b64u(v["bob_xw_seed_b64url"] as! String), mk: b64u(v["bob_mk_seed_b64url"] as! String))
        let bobIdObj = (v["bob_public_bundle"] as! [String: Any])["id"]!
        let bobIdStr = String(decoding: try JSONSerialization.data(withJSONObject: bobIdObj), as: UTF8.self)
        let startEnv = b64(v["start_envelope_b64"] as! String)
        let acc = try Session.accept(config: cfg, me: bobBundle, envelope: startEnv, context: v["context"] as! String, myIdJSON: bobIdStr)!
        XCTAssertEqual(String(decoding: acc.plaintext, as: UTF8.self), v["start_plaintext"] as! String)
        XCTAssertEqual(toHex(try acc.session.sessionHash()), v["session_hash_hex"] as! String)
        XCTAssertEqual(try acc.session.safetyNumber(), (v["safety_number_ana"] as! [String]).joined(separator: " "))

        var badStart = startEnv; badStart[50] ^= 0xff
        XCTAssertNil(try Session.accept(config: cfg, me: bobBundle, envelope: badStart, context: v["context"] as! String, myIdJSON: bobIdStr))

        let storageKey = Data((0..<32).map { UInt8((0xaa + $0) & 0xff) })
        let gen = UInt64(v["sealed_state_gen"] as! Int)
        let tok = hexBytes(v["sealed_state_token_hex"] as! String)
        let blob = hexBytes(v["sealed_state_hex"] as! String)
        let expected = try SealedStateGuard.withExpected(generation: gen, saveToken: tok)
        let imp = try Session.importSealed(config: cfg, storageKey: storageKey, blob: blob, expected: expected)
        let ongoing = b64(v["ongoing_envelope_b64"] as! String)
        XCTAssertTrue(try imp.session.matchesHeaderTag(envelope: ongoing))
        if case .opened(let pt) = try imp.session.open(envelope: ongoing) {
            XCTAssertEqual(String(decoding: pt, as: UTF8.self), v["ongoing_plaintext"] as! String)
        } else { XCTFail("expected opened") }
        if case .again = try imp.session.open(envelope: ongoing) {} else { XCTFail("expected again") }
        let higher = try SealedStateGuard.withExpected(generation: gen + 1, saveToken: tok)
        XCTAssertThrowsError(try Session.importSealed(config: cfg, storageKey: storageKey, blob: blob, expected: higher))
    }

    func testDelegationVectors() throws {
        let v = try loadVector("delegation.json")
        let cfg = try NamespaceConfig(namespace: v["namespace"] as! String)
        let reqData = try JSONSerialization.data(withJSONObject: v["device1_link_request"]!)
        let reqStr = String(decoding: reqData, as: UTF8.self)
        let sn = try pairingSafetyNumber(
            config: cfg,
            rootEdPub: b64u(v["root_ed_pub_b64url"] as! String),
            rootMldsaPub: b64u(v["root_mldsa_pub_b64url"] as! String),
            reqJSON: reqStr
        )
        XCTAssertEqual(sn, v["pairing_safety_number"] as! [String])

        let nowS = UInt64(v["now_unix_s"] as! Int)
        let expS = UInt64(v["expires_at"] as! Int)
        let cert1 = String(decoding: try JSONSerialization.data(withJSONObject: v["cert1"]!), as: UTF8.self)
        let cert2 = String(decoding: try JSONSerialization.data(withJSONObject: v["cert2"]!), as: UTF8.self)
        let cert2RoomOnly = String(decoding: try JSONSerialization.data(withJSONObject: v["cert2_room_only"]!), as: UTF8.self)
        let rootHex = (v["root_fingerprint"] as! [String: String])["hex"]!
        let dev1Hex = (v["device1_fingerprint"] as! [String: String])["hex"]!

        let info = try XCTUnwrap(verifyDelegationCert(config: cfg, certJSON: cert1, requiredCap: CAP_ROOM, nowUnixS: nowS))
        XCTAssertEqual(info.root.hex, rootHex)
        XCTAssertEqual(info.device.hex, dev1Hex)
        XCTAssertNil(try verifyDelegationCert(config: cfg, certJSON: cert1, requiredCap: CAP_ROOM, nowUnixS: expS))
        XCTAssertNil(try verifyDelegationCert(config: cfg, certJSON: cert2RoomOnly, requiredCap: CAP_SESSION, nowUnixS: nowS))

        let rev1 = String(decoding: try JSONSerialization.data(withJSONObject: v["revoke_device1"]!), as: UTF8.self)
        let revFloor3 = String(decoding: try JSONSerialization.data(withJSONObject: v["revoke_floor_3"]!), as: UTF8.self)
        XCTAssertEqual(try verifyRevocationTombstone(config: cfg, tombstoneJSON: rev1)?.hex, rootHex)

        let store = RevocationStore()
        XCTAssertTrue(try store.ingestJSON(config: cfg, tombstoneJSON: rev1))
        XCTAssertFalse(try store.ingestJSON(config: cfg, tombstoneJSON: rev1))
        XCTAssertTrue(try store.isCertRevokedJSON(config: cfg, certJSON: cert1))
        XCTAssertFalse(try store.isCertRevokedJSON(config: cfg, certJSON: cert2))
        XCTAssertTrue(try store.ingestJSON(config: cfg, tombstoneJSON: revFloor3))
        XCTAssertEqual(try store.minValidSerial(rootHex), 3)
        XCTAssertTrue(try store.isCertRevokedJSON(config: cfg, certJSON: cert2))
        XCTAssertFalse(try store.ingestJSON(config: cfg, tombstoneJSON: rev1))
        XCTAssertEqual(try store.minValidSerial(rootHex), 3)

        let bobBundle = try PrivateBundle.fromSeeds(
            kx: b64u(v["bob_kx_seed_b64url"] as! String),
            xw: b64u(v["bob_xw_seed_b64url"] as! String),
            mk: b64u(v["bob_mk_seed_b64url"] as! String)
        )
        let bobIdObj = (v["bob_public_bundle"] as! [String: Any])["id"]!
        let bobIdStr = String(decoding: try JSONSerialization.data(withJSONObject: bobIdObj), as: UTF8.self)
        let env = b64(v["session_start_envelope_b64"] as! String)
        let acc = try XCTUnwrap(
            Session.accept(
                config: cfg,
                me: bobBundle,
                envelope: env,
                context: v["session_context"] as! String,
                myIdJSON: bobIdStr,
                nowUnixS: nowS
            )
        )
        XCTAssertEqual(String(decoding: acc.plaintext, as: UTF8.self), "hello delegated")
        XCTAssertEqual(try acc.session.safetyNumberGroups(), v["session_safety_number"] as! [String])
        XCTAssertEqual(try acc.session.peerIdentity()?.hex, rootHex)
        XCTAssertEqual(try acc.session.peerDelegation()?.device.hex, dev1Hex)
        XCTAssertNil(
            try Session.accept(
                config: cfg,
                me: bobBundle,
                envelope: env,
                context: v["session_context"] as! String,
                myIdJSON: bobIdStr,
                nowUnixS: nowS,
                revocations: store
            )
        )

        let opened = try XCTUnwrap(
            ffiOpenMailboxBlob(
                cfg: cfg.raw,
                mailboxRoomId: v["mailbox_room_id"] as! String,
                kMbx: b64(v["mailbox_key_b64"] as! String),
                blob: hexBytes(v["mailbox_revoke_blob_hex"] as! String),
                maxJsonDepth: 32
            )
        )
        let parsed = try JSONSerialization.jsonObject(with: Data(opened.utf8)) as! [String: Any]
        XCTAssertEqual(parsed["kind"] as! String, "revoke")
        let revWant = (v["revoke_device1"] as! [String: Any])["rev_seq"] as! Int
        let revGot = (parsed["tombstone"] as! [String: Any])["rev_seq"] as! Int
        XCTAssertEqual(revGot, revWant)

        acc.session.dispose()
        bobBundle.dispose()
        store.dispose()
        cfg.dispose()
    }

    func testSFrameMediaVectors() throws {
        let v = try loadVector("sframe-media.json")
        let epochHex = v["epoch_hex"] as! String
        let epoch = hexBytes(epochHex)
        let kidHex = try sframeMakeKid(epoch: epoch, ratchetStep: 2, streamSlot: 7)
        let parts = try sframeSplitKid(kidHex: kidHex)
        XCTAssertEqual(parts.epoch, epoch)
        XCTAssertEqual(parts.ratchetStep, 2)
        XCTAssertEqual(parts.streamSlot, 7)
        let smallHdr = try sframeEncodeHeader(kidHex: "0000000000000003", ctrHex: "0000000000000005")
        XCTAssertEqual(smallHdr.map { String(format: "%02x", $0) }.joined(), v["header_small_hex"] as! String)
        let largeHdr = try sframeEncodeHeader(kidHex: kidHex, ctrHex: "0000000001000000")
        XCTAssertEqual(largeHdr.map { String(format: "%02x", $0) }.joined(), v["header_large_hex"] as! String)
        let dec = sframeDecodeHeader(largeHdr)
        XCTAssertEqual(dec?.kidHex, kidHex)
        XCTAssertEqual(dec?.ctrHex, "0000000001000000")
        for bad in [Data([0x80, 0x03]), Data([0x90, 0x00, 0x08]), Data([0x08, 0x05]), Data([0x09, 0x00, 0x08])] {
            XCTAssertNil(sframeDecodeHeader(bad))
        }
    }
}
