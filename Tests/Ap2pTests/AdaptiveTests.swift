import XCTest
import Foundation
@testable import Ap2p

private let b32Alpha = Array("abcdefghijklmnopqrstuvwxyz234567")

private func encVarint(_ n: Int) -> Data {
    var out = Data()
    var v = n
    repeat {
        var b = UInt8(v & 0x7f)
        v >>= 7
        if v != 0 { b |= 0x80 }
        out.append(b)
    } while v != 0
    return out
}

private func decVarint(_ data: Data, _ off: inout Int) -> Int {
    var val = 0
    var shift = 0
    while true {
        let b = Int(data[off])
        off += 1
        val |= (b & 0x7f) << shift
        if (b & 0x80) == 0 { return val }
        shift += 7
    }
}

private func b32Enc(_ bytes: Data) -> String {
    var out = "b"
    var bits = 0
    var val = 0
    for byte in bytes {
        val = (val << 8) | Int(byte)
        bits += 8
        while bits >= 5 {
            out.append(b32Alpha[(val >> (bits - 5)) & 31])
            bits -= 5
        }
    }
    if bits > 0 { out.append(b32Alpha[(val << (5 - bits)) & 31]) }
    return out
}

private func b32Dec(_ s: String) -> Data {
    let raw = s.hasPrefix("b") ? String(s.dropFirst()) : s
    var out = Data()
    var bits = 0
    var val = 0
    for ch in raw {
        let idx = b32Alpha.firstIndex(of: ch)!
        val = (val << 5) | idx
        bits += 5
        if bits >= 8 {
            out.append(UInt8((val >> (bits - 8)) & 0xff))
            bits -= 8
        }
    }
    return out
}

private func packCar(_ rootCid: String, _ blocks: [(String, Data)]) -> Data {
    var hdr = Data([0xa2, 0x65, 0x72, 0x6f, 0x6f, 0x74, 0x73, 0x81, 0xd8, 42, 0x58, 37, 0x00])
    hdr.append(b32Dec(rootCid))
    hdr.append(contentsOf: [0x67, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x01])
    var out = Data()
    out.append(encVarint(hdr.count))
    out.append(hdr)
    for (cid, d) in blocks {
        let cb = b32Dec(cid)
        out.append(encVarint(cb.count + d.count))
        out.append(cb)
        out.append(d)
    }
    return out
}

private func unpackCar(_ buf: Data) -> (String, [(String, Data)]) {
    var off = 0
    let hlen = decVarint(buf, &off)
    let root = b32Enc(buf.subdata(in: (off + 13)..<(off + 49)))
    off += hlen
    var blocks: [(String, Data)] = []
    while off < buf.count {
        let slen = decVarint(buf, &off)
        let cid = b32Enc(buf.subdata(in: off..<(off + 36)))
        let d = buf.subdata(in: (off + 36)..<(off + slen))
        off += slen
        blocks.append((cid, d))
    }
    return (root, blocks)
}

private final class LoopbackHttpServer: @unchecked Sendable {
    private let listenFd: Int32
    let port: UInt16
    private let handler: (String, String, Data) -> (Int, String, Data)
    private var stopped = false
    private let lock = NSLock()

    init(handler: @escaping (String, String, Data) -> (Int, String, Data)) throws {
        self.handler = handler
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        precondition(fd >= 0)
        testConfigureNoSigPipe(fd)
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0
        let br = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        precondition(br == 0)
        precondition(listen(fd, 64) == 0)
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        self.listenFd = fd
        self.port = UInt16(bigEndian: bound.sin_port)
        DispatchQueue.global(qos: .userInitiated).async { self.acceptLoop() }
    }

    private func isStopped() -> Bool {
        lock.lock(); defer { lock.unlock() }; return stopped
    }

    func stop() {
        lock.lock(); stopped = true; lock.unlock()
        close(listenFd)
    }

    private func acceptLoop() {
        while !isStopped() {
            let cfd = accept(listenFd, nil, nil)
            if cfd < 0 { break }
            testConfigureNoSigPipe(cfd)
            DispatchQueue.global(qos: .userInitiated).async { self.serve(cfd) }
        }
    }

    private func serve(_ cfd: Int32) {
        defer { close(cfd) }
        var buf = Data()
        var tmp = [UInt8](repeating: 0, count: 4096)
        let sep = Data("\r\n\r\n".utf8)
        var sepRange: Range<Data.Index>?
        while sepRange == nil {
            let n = recv(cfd, &tmp, tmp.count, 0)
            if n <= 0 { return }
            buf.append(contentsOf: tmp[0..<n])
            sepRange = buf.range(of: sep)
        }
        let head = String(decoding: buf.subdata(in: 0..<sepRange!.lowerBound), as: UTF8.self)
        let lines = head.components(separatedBy: "\r\n")
        let reqParts = lines[0].split(separator: " ")
        guard reqParts.count >= 2 else { return }
        let method = String(reqParts[0])
        let path = String(reqParts[1])
        var cl = 0
        for l in lines.dropFirst() {
            if let idx = l.firstIndex(of: ":"), l[..<idx].lowercased() == "content-length" {
                cl = Int(l[l.index(after: idx)...].trimmingCharacters(in: .whitespaces)) ?? 0
            }
        }
        let bodyStart = sepRange!.upperBound
        while buf.count < bodyStart + cl {
            let n = recv(cfd, &tmp, tmp.count, 0)
            if n <= 0 { break }
            buf.append(contentsOf: tmp[0..<n])
        }
        let body = cl > 0 ? Data(buf.subdata(in: bodyStart..<min(buf.count, bodyStart + cl))) : Data()
        let (status, ct, rbody) = handler(method, path, body)
        let hdr = "HTTP/1.1 \(status) OK\r\nContent-Type: \(ct)\r\nContent-Length: \(rbody.count)\r\nConnection: close\r\n\r\n"
        var resp = Data(hdr.utf8)
        resp.append(rbody)
        resp.withUnsafeBytes { ptr in
            var sent = 0
            while sent < resp.count {
                let n = send(cfd, ptr.baseAddress! + sent, resp.count - sent, 0)
                if n <= 0 { break }
                sent += n
            }
        }
    }
}

final class AdaptiveTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        testIgnoreSigPipeProcessWide()
    }

    func testAdaptivePinsCrossModeFallbackAndRepair() async throws {
        XCTAssertEqual(pinTransferTimeoutSeconds(0), 45)
        XCTAssertEqual(pinBlockTimeoutSeconds(65_536), 79)

        let lock = NSLock()
        var blocks: [String: Data] = [:]
        var pins: [String: [String]] = [:]
        var forceCarPost = 0
        var forceCarGet = 0
        var force409 = false
        var dropMissingOnce = false
        var tamperCid = ""
        var headProbes = 0
        var carPosts = 0
        var carGets = 0
        var commits = 0

        let srv = try LoopbackHttpServer { method, path, body in
            lock.lock(); defer { lock.unlock() }
            if method == "POST" && path == "/pins/v1/car" {
                carPosts += 1
                if forceCarPost != 0 { return (forceCarPost, "application/json", Data("{\"error\":\"car_too_large\"}".utf8)) }
                let (root, bs) = unpackCar(body)
                for (c, d) in bs { blocks[c] = d }
                pins[root] = bs.map { $0.0 }
                return (201, "application/json", Data("{\"cid\":\"\(root)\"}".utf8))
            }
            if method == "GET" && path.hasPrefix("/pins/v1/car/") {
                carGets += 1
                if forceCarGet != 0 { return (forceCarGet, "application/json", Data("{\"error\":\"car_too_large\"}".utf8)) }
                let cid = String(path.dropFirst("/pins/v1/car/".count))
                guard let refs = pins[cid] else { return (404, "application/json", Data()) }
                let blks = refs.compactMap { c in blocks[c].map { (c, $0) } }
                return (200, "application/vnd.ipld.car", packCar(cid, blks))
            }
            if method == "HEAD" && path.hasPrefix("/pins/v1/blocks/") {
                headProbes += 1
                let cid = String(path.dropFirst("/pins/v1/blocks/".count))
                return (blocks[cid] != nil ? 200 : 404, "application/octet-stream", Data())
            }
            if method == "PUT" && path.hasPrefix("/pins/v1/blocks/") {
                let cid = String(path.dropFirst("/pins/v1/blocks/".count))
                blocks[cid] = body
                return (201, "application/json", Data("{\"cid\":\"\(cid)\"}".utf8))
            }
            if method == "GET" && path.hasPrefix("/pins/v1/blocks/") {
                let cid = String(path.dropFirst("/pins/v1/blocks/".count))
                guard var d = blocks[cid] else { return (404, "application/json", Data()) }
                if !tamperCid.isEmpty && cid == tamperCid { d[d.count - 1] ^= 1 }
                return (200, "application/octet-stream", d)
            }
            if method == "POST" && path.hasPrefix("/pins/v1/pins/") {
                commits += 1
                if force409 { return (409, "application/json", Data("{\"error\":\"pin_exists\"}".utf8)) }
                let cid = String(path.dropFirst("/pins/v1/pins/".count))
                let obj = (try? JSONSerialization.jsonObject(with: body) as? [String: Any]) ?? [:]
                let chks = (obj["chunks"] as? [String]) ?? []
                if dropMissingOnce {
                    dropMissingOnce = false
                    blocks.removeValue(forKey: chks[0])
                    let rb = try! JSONSerialization.data(withJSONObject: ["error": "missing_blocks", "missing": [chks[0]]])
                    return (400, "application/json", rb)
                }
                let missing = chks.filter { blocks[$0] == nil }
                if !missing.isEmpty {
                    let rb = try! JSONSerialization.data(withJSONObject: ["error": "missing_blocks", "missing": missing])
                    return (400, "application/json", rb)
                }
                blocks[cid] = body
                var seen = Set<String>()
                var refs = [cid]
                for c in chks where seen.insert(c).inserted { refs.append(c) }
                pins[cid] = refs
                return (201, "application/json", Data("{\"cid\":\"\(cid)\",\"deduped\":false}".utf8))
            }
            return (404, "application/json", Data())
        }
        defer { srv.stop() }

        let client = try PinClient(baseUrl: "http://127.0.0.1:\(srv.port)", token: "tok", allowCleartext: true)
        let payload = Data((0..<20_000).map { UInt8($0 % 251) })

        let dCar = try await client.putBlob(payload, chunkSize: 4096)
        let gCar = try await client.getBlob(dCar)
        XCTAssertEqual(gCar, payload)
        lock.withLock { XCTAssertEqual(carPosts, 1); XCTAssertEqual(carGets, 1) }

        let dCh = try await client.putBlobChunked(payload, options: PinTransferOptions(chunkSize: 4096))
        let gChToCar = try await client.getBlob(dCh)
        let gCarToCh = try await client.getBlobChunked(dCar)
        XCTAssertEqual(gChToCar, payload)
        XCTAssertEqual(gCarToCh, payload)

        lock.withLock { forceCarPost = 413; forceCarGet = 413; dropMissingOnce = true }
        let dFb = try await client.putBlob(payload, chunkSize: 4096)
        let gFb = try await client.getBlob(dFb)
        XCTAssertEqual(gFb, payload)
        lock.withLock { XCTAssertGreaterThan(headProbes, 0); XCTAssertGreaterThanOrEqual(commits, 2); force409 = true }

        do {
            _ = try await client.putBlobChunked(payload, options: PinTransferOptions(chunkSize: 4096))
            XCTFail("expected 409")
        } catch {
            XCTAssertTrue(String(describing: error).contains("409"))
        }

        lock.withLock { force409 = false; tamperCid = pins[dCar.cid]![1] }
        do {
            _ = try await client.getBlobChunked(dCar)
            XCTFail("expected merkle mismatch")
        } catch {}
    }

    func testMailboxAdaptivePollLimitFallback() async throws {
        let lock = NSLock()
        var msgs: [[String: String]] = []
        var limits: [Int] = []
        let srv = try LoopbackHttpServer { method, path, body in
            if method == "POST" {
                lock.lock()
                let seq = String(msgs.count + 1)
                msgs.append(["seq": seq, "payload": body.base64EncodedString()])
                lock.unlock()
                return (201, "application/json", Data("{\"seq\":\"\(seq)\"}".utf8))
            }
            if method == "GET" {
                let comps = URLComponents(string: "http://127.0.0.1\(path)")
                let after = Int(comps?.queryItems?.first(where: { $0.name == "after" })?.value ?? "0") ?? 0
                let lim = Int(comps?.queryItems?.first(where: { $0.name == "limit" })?.value ?? "50") ?? 50
                lock.lock(); limits.append(lim); lock.unlock()
                if lim > 5 {
                    Thread.sleep(forTimeInterval: 1.4)
                    return (200, "application/json", Data("{\"messages\":[],\"has_more\":false}".utf8))
                }
                lock.lock()
                let filtered = msgs.filter { (Int($0["seq"] ?? "0") ?? 0) > after }
                let page = Array(filtered.prefix(lim))
                let oldest = msgs.first?["seq"] ?? "0"
                let more = filtered.count > lim
                lock.unlock()
                let obj: [String: Any] = ["oldest_seq": oldest, "messages": page, "has_more": more]
                return (200, "application/json", try! JSONSerialization.data(withJSONObject: obj))
            }
            return (404, "application/json", Data())
        }
        defer { srv.stop() }

        let cfg = try NamespaceConfig(namespace: "app-a")
        let sec = try RoomSecret.fromBytes(Data(repeating: 7, count: 32))
        let mb = try MailboxClient(
            baseUrl: "http://127.0.0.1:\(srv.port)",
            config: cfg,
            secret: sec,
            rotation: .dailyUtc(lookbackDays: 0),
            token: "tok",
            allowCleartext: true,
            pollTimeoutSeconds: 1
        )
        for i in 0..<7 {
            _ = try await mb.depositJson(["n": i])
        }
        let got = try await mb.poll()
        XCTAssertEqual(got.count, 7)
        lock.withLock {
            XCTAssertEqual(limits.first, 50)
            XCTAssertTrue(limits.dropFirst().allSatisfy { $0 == 5 })
        }
        await mb.dispose()
    }
}
