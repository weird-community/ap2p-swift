import XCTest
import Foundation
@testable import Ap2p

#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

private final class MockMailboxHTTPServer: @unchecked Sendable {
    private let listenFd: Int32
    let port: UInt16
    var url: String { "http://127.0.0.1:\(port)" }
    private let lock = NSLock()
    private var online = true
    private var stopped = false
    private var seq: UInt64
    private var store: [String: [(UInt64, Data)]] = [:]

    init(startSeq: UInt64) throws {
        self.seq = startSeq
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Ap2pError.transport("socket failed") }
        testConfigureNoSigPipe(fd)
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
#if canImport(Darwin)
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
#else
                Glibc.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
#endif
            }
        }
        guard bindRes == 0, listen(fd, 16) == 0 else {
            close(fd)
            throw Ap2pError.transport("bind/listen failed")
        }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        self.listenFd = fd
        self.port = UInt16(bigEndian: bound.sin_port)
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.acceptLoop()
        }
    }

    func setOnline(_ value: Bool) {
        lock.lock()
        online = value
        lock.unlock()
    }

    func stop() {
        lock.lock()
        guard !stopped else { lock.unlock(); return }
        stopped = true
        lock.unlock()
        close(listenFd)
    }

    deinit { stop() }

    private func acceptLoop() {
        while true {
            let client = accept(listenFd, nil, nil)
            if client < 0 { break }
            testConfigureNoSigPipe(client)
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.handle(client)
            }
        }
    }

    private func handle(_ fd: Int32) {
        defer { close(fd) }
        lock.lock()
        let isOnline = online
        lock.unlock()
        if !isOnline {
            let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            resp.utf8CString.withUnsafeBufferPointer { _ = send(fd, $0.baseAddress, $0.count - 1, 0) }
            return
        }
        var buf = Data()
        var tmp = [UInt8](repeating: 0, count: 4096)
        let sep = Data("\r\n\r\n".utf8)
        var headerEnd: Int?
        while headerEnd == nil {
            let n = recv(fd, &tmp, tmp.count, 0)
            if n <= 0 { return }
            buf.append(contentsOf: tmp[..<n])
            if let r = buf.range(of: sep) {
                headerEnd = r.upperBound
            }
        }
        guard let hEnd = headerEnd else { return }
        let head = String(decoding: buf[..<hEnd], as: UTF8.self)
        let lines = head.split(separator: "\r\n", omittingEmptySubsequences: false)
        let parts = lines.first?.split(separator: " ") ?? []
        guard parts.count >= 2 else { return }
        let method = String(parts[0])
        let target = String(parts[1])
        var contentLen = 0
        for l in lines.dropFirst() {
            if l.lowercased().hasPrefix("content-length:") {
                contentLen = Int(l.split(separator: ":", maxSplits: 1)[1].trimmingCharacters(in: .whitespaces)) ?? 0
            }
        }
        while buf.count - hEnd < contentLen {
            let n = recv(fd, &tmp, tmp.count, 0)
            if n <= 0 { break }
            buf.append(contentsOf: tmp[..<n])
        }
        let body = Data(buf[hEnd..<min(buf.count, hEnd + contentLen)])

        var status = "404 Not Found"
        var respBody = Data("{}".utf8)
        if method == "GET" && target == "/mailbox-credentials" {
            status = "200 OK"
            respBody = Data(#"{"token":"tok-mock","ttl":3600}"#.utf8)
        } else if method == "POST" && target.hasPrefix("/mailbox/v1/rooms/") {
            let room = String(target.split(separator: "/")[3])
            lock.lock()
            let cur = seq
            seq += 1
            store[room, default: []].append((cur, body))
            lock.unlock()
            status = "201 Created"
            respBody = Data("{\"seq\":\"\(cur)\"}".utf8)
        } else if method == "GET" && target.hasPrefix("/mailbox/v1/rooms/") {
            let comps = target.split(separator: "?", maxSplits: 1)
            let room = String(comps[0].split(separator: "/")[3])
            var after: UInt64 = 0
            if comps.count == 2 {
                for kv in comps[1].split(separator: "&") {
                    if kv.hasPrefix("after=") {
                        after = UInt64(kv.dropFirst(6)) ?? 0
                    }
                }
            }
            lock.lock()
            let list = store[room] ?? []
            lock.unlock()
            let oldest = list.first.map { String($0.0) } ?? "0"
            let msgs = list.filter { $0.0 > after }.map { ["seq": String($0.0), "payload": $0.1.base64EncodedString()] }
            status = "200 OK"
            respBody = (try? JSONSerialization.data(withJSONObject: ["oldest_seq": oldest, "messages": msgs])) ?? Data("{}".utf8)
        }
        var packet = Data("HTTP/1.1 \(status)\r\nContent-Type: application/json\r\nContent-Length: \(respBody.count)\r\nConnection: close\r\n\r\n".utf8)
        packet.append(respBody)
        packet.withUnsafeBytes { raw in
            var sent = 0
            while sent < raw.count {
                let n = send(fd, raw.baseAddress!.advanced(by: sent), raw.count - sent, 0)
                if n <= 0 { break }
                sent += n
            }
        }
    }
}

final class MultihomeTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        testIgnoreSigPipeProcessWide()
    }

    func testMultiInviteFragmentRoundtrip() throws {
        let sec = try RoomSecret.generate()
        let eps = ["wss://op1.example/ws", "ws://examplehiddenserviceaddress.onion/ws"]
        let frag = try encodeMultiInviteFragment(secret: sec, endpoints: eps, param: "r")
        let parsed = parseMultiInviteFragment(frag, param: "r")
        XCTAssertNotNil(parsed)
        XCTAssertEqual(try parsed!.secret.toBase64Url(), try sec.toBase64Url())
        XCTAssertEqual(parsed!.endpoints, eps)
        XCTAssertEqual(try parseInviteFragment(frag, param: "r")?.toBase64Url(), try sec.toBase64Url())
    }

    func testRoomProxyFailClosedAcrossSecondaryEndpoint() async throws {
        let cfg = try NamespaceConfig(namespace: "org.example.swift-multi/v1")
        let sec = try RoomSecret.generate()
        do {
            _ = try await Room.connect(RoomOptions(
                endpoints: [
                    RoomEndpoint(wsUrl: "ws://127.0.0.1:1/ws", allowCleartext: true),
                    RoomEndpoint(wsUrl: "ws://hidden.example.invalid/ws", proxy: ProxyConfig(url: "socks5://127.0.0.1:9050")),
                ],
                config: cfg,
                secret: sec
            ))
            XCTFail("expected fail-closed error when secondary endpoint sets proxy without wsOnly")
        } catch {
            // Expected
        }
    }

    func testMailboxStripingSkewedClocksAndFailover() async throws {
        let cfg = try NamespaceConfig(namespace: "org.example.swift-multi-mbx/v1")
        let sec = try RoomSecret.generate()
        let m1 = try MockMailboxHTTPServer(startSeq: 5_000_000)
        let m2 = try MockMailboxHTTPServer(startSeq: 1)
        defer { m1.stop(); m2.stop() }

        let senderBoth = try MailboxClient(
            endpoints: [
                MailboxEndpoint(baseUrl: m1.url, allowCleartext: true),
                MailboxEndpoint(baseUrl: m2.url, allowCleartext: true),
            ],
            config: cfg,
            secret: sec,
            rotation: .static
        )
        let senderM2 = try MailboxClient(
            baseUrl: m2.url,
            config: cfg,
            secret: sec,
            rotation: .static,
            allowCleartext: true
        )
        let reader = try MailboxClient(
            endpoints: [
                MailboxEndpoint(baseUrl: m1.url, allowCleartext: true),
                MailboxEndpoint(baseUrl: m2.url, allowCleartext: true),
            ],
            config: cfg,
            secret: sec,
            rotation: .static
        )

        _ = try await senderBoth.depositJson(["msg": "shared"])
        let p1 = try await reader.poll()
        XCTAssertEqual(p1.count, 1)
        XCTAssertTrue(p1[0].contains("shared"))

        _ = try await senderM2.depositJson(["msg": "m2-only"])
        let p2 = try await reader.poll()
        XCTAssertEqual(p2.count, 1)
        XCTAssertTrue(p2[0].contains("m2-only"))

        m1.setOnline(false)
        _ = try await senderBoth.depositJson(["msg": "failover"])
        let p3 = try await reader.poll()
        XCTAssertEqual(p3.count, 1)
        XCTAssertTrue(p3[0].contains("failover"))

        await senderBoth.dispose()
        await senderM2.dispose()
        await reader.dispose()
    }

    func testCoverTrafficEmitsChaffWithZeroSpuriousEvents() async throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Ap2pError.transport("socket failed") }
        testConfigureNoSigPipe(fd)
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
#if canImport(Darwin)
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
#else
                Glibc.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
#endif
            }
        }
        guard bindRes == 0, listen(fd, 16) == 0 else {
            close(fd)
            throw Ap2pError.transport("bind/listen failed")
        }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        let port = UInt16(bigEndian: bound.sin_port)
        let wsUrl = "ws://127.0.0.1:\(port)/ws"
        let relay = _MockWsRelay(listenFd: fd)
        defer { relay.stop() }

        let cfg = try NamespaceConfig(namespace: "org.example.swift-cover/v1")
        let sec = try RoomSecret.generate()
        let (ra, _) = try await Room.connect(RoomOptions(
            wsUrl: wsUrl,
            config: cfg,
            secret: sec,
            ipPrivacy: .wsOnly,
            coverTraffic: CoverTrafficConfig(
                enabled: true,
                schedule: .steady,
                intervalMs: 100,
                jitterMs: 0,
                minPadBytes: 256,
                maxPadBytes: 512
            ),
            allowCleartext: true
        ))
        let (rb, streamB) = try await Room.connect(RoomOptions(
            wsUrl: wsUrl,
            config: cfg,
            secret: sec,
            ipPrivacy: .wsOnly,
            allowCleartext: true
        ))

        try await Task.sleep(nanoseconds: 650_000_000)
        XCTAssertGreaterThanOrEqual(relay.signalCount, 6)
        try await ra.sendJson(["real": "swift-ok"])

        var gotReal = false
        let deadline = Date().addingTimeInterval(2.0)
        var it = streamB.makeAsyncIterator()
        while Date() < deadline {
            guard let ev = await it.next() else { break }
            switch ev {
            case .binary:
                XCTFail("unexpected binary event from chaff")
            case .message(_, let payloadJSON):
                XCTAssertTrue(payloadJSON.contains("swift-ok"))
                gotReal = true
            default:
                break
            }
            if gotReal { break }
        }
        XCTAssertTrue(gotReal)
        await ra.close()
        await rb.close()
    }
}

private final class _MockWsRelay: @unchecked Sendable {
    private let listenFd: Int32
    private let lock = NSLock()
    private var rooms: [String: [String: Int32]] = [:]
    private var _signalCount = 0
    private var stopped = false

    var signalCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _signalCount
    }

    init(listenFd: Int32) {
        self.listenFd = listenFd
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.acceptLoop()
        }
    }

    func stop() {
        lock.lock()
        guard !stopped else { lock.unlock(); return }
        stopped = true
        let fds = rooms.values.flatMap(\.values)
        rooms.removeAll()
        lock.unlock()
        close(listenFd)
        for c in fds { close(c) }
    }

    private func acceptLoop() {
        while true {
            let c = accept(listenFd, nil, nil)
            if c < 0 { break }
            testConfigureNoSigPipe(c)
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.handle(c)
            }
        }
    }

    private func sendText(_ fd: Int32, _ text: String) {
        let b = Array(text.utf8)
        var frame: [UInt8] = [0x81]
        if b.count < 126 {
            frame.append(UInt8(b.count))
        } else {
            frame.append(126)
            frame.append(UInt8((b.count >> 8) & 0xff))
            frame.append(UInt8(b.count & 0xff))
        }
        frame.append(contentsOf: b)
        frame.withUnsafeBytes { raw in
            var sent = 0
            while sent < raw.count {
                let n = send(fd, raw.baseAddress!.advanced(by: sent), raw.count - sent, 0)
                if n <= 0 { break }
                sent += n
            }
        }
    }

    private func readExact(_ fd: Int32, _ n: Int) -> [UInt8]? {
        var out = [UInt8](repeating: 0, count: n)
        var got = 0
        while got < n {
            let r = out.withUnsafeMutableBytes { recv(fd, $0.baseAddress!.advanced(by: got), n - got, 0) }
            if r <= 0 { return nil }
            got += r
        }
        return out
    }

    private func handle(_ fd: Int32) {
        var joined: (String, String)?
        defer {
            if let (rm, pr) = joined {
                lock.lock()
                rooms[rm]?.removeValue(forKey: pr)
                lock.unlock()
            }
            close(fd)
        }
        var hdr = Data()
        var tmp = [UInt8](repeating: 0, count: 1)
        let sep = Data("\r\n\r\n".utf8)
        while hdr.range(of: sep) == nil {
            if recv(fd, &tmp, 1, 0) <= 0 { return }
            hdr.append(tmp[0])
            if hdr.count > 16384 { return }
        }
        let headStr = String(decoding: hdr, as: UTF8.self)
        guard let keyLine = headStr.split(separator: "\r\n").first(where: { $0.lowercased().hasPrefix("sec-websocket-key:") }) else { return }
        let key = keyLine.split(separator: ":", maxSplits: 1)[1].trimmingCharacters(in: .whitespaces)
        let acceptVal = _sha1Base64(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
        let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: \(acceptVal)\r\n\r\n"
        resp.utf8CString.withUnsafeBufferPointer { _ = send(fd, $0.baseAddress, $0.count - 1, 0) }

        while let h = readExact(fd, 2) {
            if (h[0] & 0x0f) == 0x8 { break }
            let masked = (h[1] & 0x80) != 0
            var length = Int(h[1] & 0x7f)
            if length == 126 {
                guard let ext = readExact(fd, 2) else { break }
                length = (Int(ext[0]) << 8) | Int(ext[1])
            } else if length == 127 {
                guard let ext = readExact(fd, 8) else { break }
                length = ext.reduce(0) { ($0 << 8) | Int($1) }
            }
            let mask = masked ? (readExact(fd, 4) ?? []) : []
            guard var payload = readExact(fd, length) else { break }
            if masked && mask.count == 4 {
                for i in 0..<payload.count { payload[i] ^= mask[i & 3] }
            }
            guard let obj = (try? JSONSerialization.jsonObject(with: Data(payload))) as? [String: Any],
                  let t = obj["t"] as? String else { continue }
            if t == "join", let rm = obj["room"] as? String, let pr = obj["peer"] as? String {
                lock.lock()
                var map = rooms[rm] ?? [:]
                let existing = Array(map.keys)
                let others = Array(map.values)
                map[pr] = fd
                rooms[rm] = map
                lock.unlock()
                if let jb = try? JSONSerialization.data(withJSONObject: ["t": "peer-joined", "peer": pr]) {
                    let jt = String(decoding: jb, as: UTF8.self)
                    for o in others { sendText(o, jt) }
                }
                joined = (rm, pr)
                if let pb = try? JSONSerialization.data(withJSONObject: ["t": "peers", "peers": existing]) {
                    sendText(fd, String(decoding: pb, as: UTF8.self))
                }
            } else if t == "signal", let (rm, from) = joined, let to = obj["to"] as? String, let pl = obj["payload"] {
                lock.lock()
                _signalCount += 1
                let target = rooms[rm]?[to]
                lock.unlock()
                if let target, let sb = try? JSONSerialization.data(withJSONObject: ["t": "signal", "from": from, "payload": pl]) {
                    sendText(target, String(decoding: sb, as: UTF8.self))
                }
            } else if t == "leave" {
                break
            }
        }
    }
}

private func _sha1Base64(_ input: String) -> String {
    var msg = Array(input.utf8)
    let bitLen = UInt64(msg.count) * 8
    msg.append(0x80)
    while (msg.count % 64) != 56 { msg.append(0) }
    for shift in stride(from: 56, through: 0, by: -8) {
        msg.append(UInt8((bitLen >> shift) & 0xff))
    }
    var h0: UInt32 = 0x67452301
    var h1: UInt32 = 0xefcdab89
    var h2: UInt32 = 0x98badcfe
    var h3: UInt32 = 0x10325476
    var h4: UInt32 = 0xc3d2e1f0
    func rol(_ x: UInt32, _ n: UInt32) -> UInt32 { (x << n) | (x >> (32 - n)) }
    var w = [UInt32](repeating: 0, count: 80)
    for offset in stride(from: 0, to: msg.count, by: 64) {
        for i in 0..<16 {
            let j = offset + i * 4
            w[i] = (UInt32(msg[j]) << 24) | (UInt32(msg[j+1]) << 16) | (UInt32(msg[j+2]) << 8) | UInt32(msg[j+3])
        }
        for i in 16..<80 { w[i] = rol(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1) }
        var a = h0, b = h1, c = h2, d = h3, e = h4
        for i in 0..<80 {
            let f: UInt32; let k: UInt32
            if i < 20 { f = (b & c) | ((~b) & d); k = 0x5a827999 }
            else if i < 40 { f = b ^ c ^ d; k = 0x6ed9eba1 }
            else if i < 60 { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc }
            else { f = b ^ c ^ d; k = 0xca62c1d6 }
            let temp = rol(a, 5) &+ f &+ e &+ k &+ w[i]
            e = d; d = c; c = rol(b, 30); b = a; a = temp
        }
        h0 = h0 &+ a; h1 = h1 &+ b; h2 = h2 &+ c; h3 = h3 &+ d; h4 = h4 &+ e
    }
    var out = [UInt8]()
    for v in [h0, h1, h2, h3, h4] {
        for shift in stride(from: 24, through: 0, by: -8) { out.append(UInt8((v >> shift) & 0xff)) }
    }
    return Data(out).base64EncodedString()
}
