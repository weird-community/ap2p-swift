import XCTest
import Foundation
import Ap2pFfi
@testable import Ap2p

private func hexToDataPin(_ hex: String) -> Data {
    var out = Data(capacity: hex.count / 2)
    var i = hex.startIndex
    while i < hex.endIndex {
        let j = hex.index(i, offsetBy: 2)
        out.append(UInt8(hex[i..<j], radix: 16)!)
        i = j
    }
    return out
}

final class PinsTests: XCTestCase {
    func testBlobMerkleVectorsAndAp2fResume() throws {
        let thisFile = URL(fileURLWithPath: #filePath)
        let pkgRoot = thisFile
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let localVec = pkgRoot.appendingPathComponent("spec/vectors/blob-merkle.json")
        let vecUrl = FileManager.default.fileExists(atPath: localVec.path)
            ? localVec
            : pkgRoot
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .appendingPathComponent("spec/vectors/blob-merkle.json")
        let raw = try Data(contentsOf: vecUrl)
        let v = try JSONSerialization.jsonObject(with: raw) as! [String: Any]
        let pt = hexToDataPin(v["plaintext_hex"] as! String)
        let key = v["key_b64url"] as! String
        let cs = UInt32(v["chunk_size"] as! Int)

        let (desc, car) = try BlobCodec.packCar(pt, keyB64Url: key, chunkSize: cs)
        let expDesc = try JSONDecoder().decode(BlobDescriptor.self, from: JSONSerialization.data(withJSONObject: v["descriptor"]!))
        XCTAssertEqual(desc, expDesc)
        XCTAssertEqual(car.count, v["car_len"] as! Int)
        XCTAssertEqual(try BlobCodec.unpackCar(car, descriptor: desc), pt)
        XCTAssertTrue(BlobCodec.verifyPlaintext(desc, plaintext: pt))
        XCTAssertFalse(BlobCodec.verifyPlaintext(desc, plaintext: Data(count: pt.count)))

        let cid = BlobCodec.cidRaw(Data("ap2p-merkle-vector".utf8))
        XCTAssertEqual(cid.map { String(format: "%02x", $0) }.joined(), v["sample_raw_cid_hex"] as! String)
        XCTAssertEqual(try BlobCodec.cidToBase32(cid), v["sample_raw_cid_base32"] as! String)
        XCTAssertEqual(try BlobCodec.cidFromBase32(v["sample_raw_cid_base32"] as! String), cid)

        let ct1 = Data(base64Encoded: v["chunk_1_ct_b64"] as! String)!
        let proof1 = hexToDataPin(v["chunk_1_proof_hex"] as! String)
        var mr = (v["merkle_root_b64url"] as! String).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while mr.count % 4 != 0 { mr += "=" }
        let root = Data(base64Encoded: mr)!
        XCTAssertTrue(BlobCodec.verifyMerkleProof(leaf: ct1, proof: proof1, expectedRoot: root))
        XCTAssertFalse(BlobCodec.verifyMerkleProof(leaf: Data("bad".utf8), proof: proof1, expectedRoot: root))

        let f = BlobCodec.decodeAp2f(hexToDataPin(v["ap2f_sample_hex"] as! String))
        XCTAssertNotNil(f)
        XCTAssertEqual(f?.kind, 3)
        XCTAssertEqual(f?.index, 1)
        XCTAssertEqual(f?.total, 3)
        XCTAssertEqual(f?.targetPeer, "0f1e2d3c4b5a69788796a5b4c3d2e1f0")

        XCTAssertThrowsError(try PinClient(baseUrl: "http://abc.onion"))

        // AP2F live transfer + resume + injection rejection
        var payload = Data(count: 20_000)
        for i in 0..<payload.count { payload[i] = UInt8((i * 23 + 9) & 0xff) }
        let alice = String(repeating: "a", count: 32)
        let bob = String(repeating: "b", count: 32)
        let mallory = String(repeating: "c", count: 32)
        let sender = try BlobSender(targetPeer: bob, plaintext: payload, chunkSize: 4096, windowChunks: 3)
        let recv = BlobReceiver(selfPeer: bob)
        let offer = try sender.offerFrame()
        let (r0, _) = recv.handleFrame(fromPeer: alice, raw: offer)
        let win = sender.handleFrame(fromPeer: bob, raw: r0[0])
        XCTAssertEqual(win.count, 3)
        var forged = win[0]
        forged[forged.count - 1] ^= 1
        XCTAssertTrue(recv.handleFrame(fromPeer: alice, raw: forged).0.isEmpty)
        XCTAssertTrue(recv.handleFrame(fromPeer: mallory, raw: win[0]).0.isEmpty)
        _ = recv.handleFrame(fromPeer: alice, raw: win[0])
        let resume = recv.resumeRequest(sender.transferIdHex)!
        var q = sender.handleFrame(fromPeer: bob, raw: resume)
        var doneId: String? = nil
        while !q.isEmpty {
            let frame = q.removeFirst()
            let (acks, done) = recv.handleFrame(fromPeer: alice, raw: frame)
            if let d = done { doneId = d }
            for a in acks { q.append(contentsOf: sender.handleFrame(fromPeer: bob, raw: a)) }
        }
        XCTAssertEqual(doneId, sender.transferIdHex)
        let gotStream = recv.takeCompleted(sender.transferIdHex)!
        XCTAssertEqual(gotStream, payload)
        XCTAssertTrue(BlobCodec.verifyPlaintext(sender.descriptor, plaintext: gotStream))
        for bad in ["[]", "null"] {
            let badOffer = try BlobCodec.encodeAp2f(FfiAp2fFrame(kind: 1, transferId: Data(repeating: 0x77, count: 16), index: 0, total: 1, targetPeer: bob, body: Data(bad.utf8)))
            XCTAssertTrue(recv.handleFrame(fromPeer: alice, raw: badOffer).0.isEmpty)
        }
        let sw = try BlobSender(targetPeer: bob, plaintext: payload, chunkSize: 4096, windowChunks: 3)
        let total = UInt32((payload.count + 4095) / 4096)
        var ackB = total.bigEndian
        let fakeAck = try BlobCodec.encodeAp2f(FfiAp2fFrame(kind: 4, transferId: sw.transferId, index: total, total: total, targetPeer: alice, body: Data(bytes: &ackB, count: 4)))
        XCTAssertTrue(sw.handleFrame(fromPeer: bob, raw: fakeAck).isEmpty)
        var rrB = Data(count: 8)
        rrB[4] = UInt8((total >> 24) & 0xff)
        rrB[5] = UInt8((total >> 16) & 0xff)
        rrB[6] = UInt8((total >> 8) & 0xff)
        rrB[7] = UInt8(total & 0xff)
        let rr = try BlobCodec.encodeAp2f(FfiAp2fFrame(kind: 2, transferId: sw.transferId, index: 0, total: total, targetPeer: alice, body: rrB))
        XCTAssertEqual(sw.handleFrame(fromPeer: bob, raw: rr).count, 3)
    }

    func testPinTransferTimeoutScaling() {
        XCTAssertEqual(pinTransferTimeoutSeconds(-1), 45)
        XCTAssertEqual(pinTransferTimeoutSeconds(0), 45)
        XCTAssertEqual(pinTransferTimeoutSeconds(1), 45)
        XCTAssertEqual(pinTransferTimeoutSeconds(30 * 65_536), 45)
        XCTAssertEqual(pinTransferTimeoutSeconds(30 * 65_536 + 1), 46)
        XCTAssertEqual(pinTransferTimeoutSeconds(32 * 1024 * 1024), 527)
        XCTAssertEqual(pinTransferTimeoutSeconds(64 * 1024 * 1024), 1039)
        XCTAssertEqual(pinBlockTimeoutSeconds(0), 45)
        XCTAssertEqual(pinBlockTimeoutSeconds(65_536), 79)
    }
}
