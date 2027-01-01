import XCTest
import Foundation
import CryptoKit
@testable import Ap2p

#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

// MARK: - Minimal loopback WebSocket relay for integration tests

private final class MockWsRelay: @unchecked Sendable {
    private let listenFd: Int32
    let port: UInt16
    var wsUrl: String { "ws://127.0.0.1:\(port)/ws" }

    private let lock = NSLock()
    private var stopped = false
    private var clients: [String: (fd: Int32, room: String, sendLock: NSLock)] = [:]
    private var rooms: [String: [String]] = [:]
    private var nextErrorForJoin: (code: String, message: String)?
    private var joinCount = 0

    init() throws {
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
        guard bindRes == 0, listen(fd, 64) == 0 else {
            close(fd)
            throw Ap2pError.transport("bind/listen failed")
        }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        self.listenFd = fd
        self.port = UInt16(bigEndian: bound.sin_port)
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.acceptLoop()
        }
    }

    func setNextJoinError(code: String, message: String) {
        lock.lock()
        nextErrorForJoin = (code, message)
        lock.unlock()
    }

    func currentJoinCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return joinCount
    }

    func dropClient(peerId: String) {
        lock.lock()
        let fd = clients[peerId]?.fd
        lock.unlock()
        if let fd {
            shutdown(fd, SHUT_RDWR)
        }
    }

    func stop() {
        lock.lock()
        guard !stopped else { lock.unlock(); return }
        stopped = true
        let fds = clients.values.map(\.fd)
        clients.removeAll()
        rooms.removeAll()
        lock.unlock()
        for fd in fds {
            shutdown(fd, SHUT_RDWR)
            close(fd)
        }
        close(listenFd)
    }

    deinit { stop() }

    private func acceptLoop() {
        while true {
            let cfd = accept(listenFd, nil, nil)
            if cfd < 0 { break }
            testConfigureNoSigPipe(cfd)
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.handleClient(cfd)
            }
        }
    }

    private func wsSendText(fd: Int32, sendLock: NSLock, text: String) {
        let payload = Data(text.utf8)
        var frame = Data([0x81])
        let len = payload.count
        if len < 126 {
            frame.append(UInt8(len))
        } else if len <= 65535 {
            frame.append(126)
            frame.append(UInt8((len >> 8) & 0xff))
            frame.append(UInt8(len & 0xff))
        } else {
            frame.append(127)
            for i in (0..<8).reversed() {
                frame.append(UInt8((UInt64(len) >> (i * 8)) & 0xff))
            }
        }
        frame.append(payload)
        sendLock.lock()
        defer { sendLock.unlock() }
        frame.withUnsafeBytes { raw in
            var sent = 0
            while sent < raw.count {
                let n = send(fd, raw.baseAddress!.advanced(by: sent), raw.count - sent, 0)
                if n <= 0 { break }
                sent += n
            }
        }
    }

    private func recvExact(fd: Int32, count: Int) -> Data? {
        var out = Data(count: count)
        var got = 0
        while got < count {
            let n = out.withUnsafeMutableBytes { raw in
                recv(fd, raw.baseAddress!.advanced(by: got), count - got, 0)
            }
            if n <= 0 { return nil }
            got += n
        }
        return out
    }

    private func handleClient(_ fd: Int32) {
        var req = Data()
        var tmp = [UInt8](repeating: 0, count: 2048)
        let sep = Data("\r\n\r\n".utf8)
        while req.range(of: sep) == nil {
            let n = recv(fd, &tmp, tmp.count, 0)
            if n <= 0 { close(fd); return }
            req.append(contentsOf: tmp[..<n])
        }
        let head = String(decoding: req, as: UTF8.self)
        var wsKey = ""
        for line in head.split(separator: "\r\n") {
            if line.lowercased().hasPrefix("sec-websocket-key:") {
                wsKey = line.split(separator: ":", maxSplits: 1)[1].trimmingCharacters(in: .whitespaces)
            }
        }
        let acceptDigest = Insecure.SHA1.hash(data: Data((wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").utf8))
        let acceptB64 = Data(acceptDigest).base64EncodedString()
        let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: \(acceptB64)\r\n\r\n"
        resp.utf8CString.withUnsafeBufferPointer { _ = send(fd, $0.baseAddress, $0.count - 1, 0) }

        let sendLock = NSLock()
        var myPeer: String?
        var myRoom: String?

        defer {
            if let p = myPeer, let r = myRoom {
                var others: [(Int32, NSLock)] = []
                lock.lock()
                if clients[p]?.fd == fd {
                    clients.removeValue(forKey: p)
                    rooms[r]?.removeAll { $0 == p }
                    for o in rooms[r] ?? [] {
                        if let c = clients[o] { others.append((c.fd, c.sendLock)) }
                    }
                }
                lock.unlock()
                let msg = "{\"t\":\"peer-left\",\"peer\":\"\(p)\"}"
                for (ofd, olk) in others {
                    wsSendText(fd: ofd, sendLock: olk, text: msg)
                }
            }
            close(fd)
        }

        while true {
            guard let hdr = recvExact(fd: fd, count: 2) else { break }
            let opcode = hdr[0] & 0x0f
            let masked = (hdr[1] & 0x80) != 0
            var length = Int(hdr[1] & 0x7f)
            if length == 126 {
                guard let ext = recvExact(fd: fd, count: 2) else { break }
                length = (Int(ext[0]) << 8) | Int(ext[1])
            } else if length == 127 {
                guard let ext = recvExact(fd: fd, count: 8) else { break }
                var v: UInt64 = 0
                for b in ext { v = (v << 8) | UInt64(b) }
                if v > 4 * 1024 * 1024 { break }
                length = Int(v)
            }
            let maskKey = masked ? recvExact(fd: fd, count: 4) : nil
            if masked && maskKey == nil { break }
            guard var payload = recvExact(fd: fd, count: length) else { break }
            if let m = maskKey {
                for i in 0..<payload.count { payload[i] ^= m[i & 3] }
            }
            if opcode == 0x8 { break }
            if opcode == 0x9 {
                var pong = Data([0x8a, UInt8(min(payload.count, 125))])
                pong.append(payload.prefix(125))
                sendLock.lock()
                pong.withUnsafeBytes { _ = send(fd, $0.baseAddress, $0.count, 0) }
                sendLock.unlock()
                continue
            }
            guard opcode == 0x1,
                  let obj = (try? JSONSerialization.jsonObject(with: payload)) as? [String: Any],
                  let t = obj["t"] as? String else { continue }

            switch t {
            case "join":
                guard let room = obj["room"] as? String, let peer = obj["peer"] as? String else { break }
                var errToSend: (String, String)?
                var existingPeers: [String] = []
                var others: [(Int32, NSLock)] = []
                lock.lock()
                joinCount += 1
                if let e = nextErrorForJoin {
                    nextErrorForJoin = nil
                    errToSend = e
                } else {
                    myPeer = peer
                    myRoom = room
                    var list = rooms[room] ?? []
                    existingPeers = list.filter { $0 != peer }
                    if !list.contains(peer) { list.append(peer) }
                    rooms[room] = list
                    clients[peer] = (fd, room, sendLock)
                    for o in existingPeers {
                        if let c = clients[o] { others.append((c.fd, c.sendLock)) }
                    }
                }
                lock.unlock()
                if let (code, msg) = errToSend {
                    if let d = try? JSONSerialization.data(withJSONObject: ["t": "error", "code": code, "message": msg]) {
                        wsSendText(fd: fd, sendLock: sendLock, text: String(decoding: d, as: UTF8.self))
                    }
                    return
                }
                if let d = try? JSONSerialization.data(withJSONObject: ["t": "peers", "peers": existingPeers]) {
                    wsSendText(fd: fd, sendLock: sendLock, text: String(decoding: d, as: UTF8.self))
                }
                if let d = try? JSONSerialization.data(withJSONObject: ["t": "peer-joined", "peer": peer]) {
                    let s = String(decoding: d, as: UTF8.self)
                    for (ofd, olk) in others {
                        wsSendText(fd: ofd, sendLock: olk, text: s)
                    }
                }
            case "signal":
                guard let from = myPeer, let to = obj["to"] as? String, let pl = obj["payload"] else { break }
                lock.lock()
                let dst = clients[to]
                lock.unlock()
                if let dst, let d = try? JSONSerialization.data(withJSONObject: ["t": "signal", "from": from, "payload": pl]) {
                    wsSendText(fd: dst.fd, sendLock: dst.sendLock, text: String(decoding: d, as: UTF8.self))
                }
            case "leave":
                return
            default:
                break
            }
        }
    }
}

// MARK: - Minimal loopback Mailbox server with Origin, token minting, expiry, 401, and paging

private final class MockIntegrationMailboxServer: @unchecked Sendable {
    private let listenFd: Int32
    let port: UInt16
    var url: String { "http://127.0.0.1:\(port)" }

    private let lock = NSLock()
    private var stopped = false
    private var mintCount = 0
    private var lastOrigin: String?
    private var validTokens: Set<String> = []
    private var tokenSeq = 0
    private var ttlSeconds = 3600
    private var force401Once = false
    private var messagesByRoom: [String: [(seq: UInt64, payload: String)]] = [:]
    private var seqByRoom: [String: UInt64] = [:]
    private var oldestOverrideByRoom: [String: UInt64] = [:]

    init() throws {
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
        guard bindRes == 0, listen(fd, 32) == 0 else {
            close(fd)
            throw Ap2pError.transport("bind/listen failed")
        }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        self.listenFd = fd
        self.port = UInt16(bigEndian: bound.sin_port)
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.acceptLoop()
        }
    }

    func stop() {
        lock.lock()
        guard !stopped else { lock.unlock(); return }
        stopped = true
        lock.unlock()
        close(listenFd)
    }

    deinit { stop() }

    func getMintCount() -> Int { lock.lock(); defer { lock.unlock() }; return mintCount }
    func getLastOrigin() -> String? { lock.lock(); defer { lock.unlock() }; return lastOrigin }
    func setTtlSeconds(_ v: Int) { lock.lock(); ttlSeconds = v; lock.unlock() }
    func triggerNext401() { lock.lock(); force401Once = true; lock.unlock() }
    func setOldestOverride(room: String, oldest: UInt64) {
        lock.lock(); oldestOverrideByRoom[room] = oldest; lock.unlock()
    }
    func knownRooms() -> [String] {
        lock.lock(); defer { lock.unlock() }; return Array(messagesByRoom.keys)
    }

    private func acceptLoop() {
        while true {
            let cfd = accept(listenFd, nil, nil)
            if cfd < 0 { break }
            testConfigureNoSigPipe(cfd)
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.handle(cfd)
            }
        }
    }

    private func sendJSON(_ fd: Int32, status: Int, reason: String, obj: [String: Any]) {
        let body = (try? JSONSerialization.data(withJSONObject: obj)) ?? Data("{}".utf8)
        let hdr = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: application/json\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        var raw = Data(hdr.utf8)
        raw.append(body)
        raw.withUnsafeBytes { p in
            var sent = 0
            while sent < p.count {
                let n = send(fd, p.baseAddress!.advanced(by: sent), p.count - sent, 0)
                if n <= 0 { break }
                sent += n
            }
        }
    }

    private func handle(_ fd: Int32) {
        defer { close(fd) }
        var buf = Data()
        var tmp = [UInt8](repeating: 0, count: 4096)
        let sep = Data("\r\n\r\n".utf8)
        var headerEnd: Int?
        while headerEnd == nil {
            let n = recv(fd, &tmp, tmp.count, 0)
            if n <= 0 { return }
            buf.append(contentsOf: tmp[..<n])
            if let r = buf.range(of: sep) { headerEnd = r.upperBound }
        }
        guard let hEnd = headerEnd else { return }
        let head = String(decoding: buf[..<hEnd], as: UTF8.self)
        let lines = head.split(separator: "\r\n", omittingEmptySubsequences: false)
        let parts = lines.first?.split(separator: " ") ?? []
        guard parts.count >= 2 else { return }
        let method = String(parts[0])
        let target = String(parts[1])
        var headers: [String: String] = [:]
        for l in lines.dropFirst() {
            if let idx = l.firstIndex(of: ":") {
                let k = l[..<idx].trimmingCharacters(in: .whitespaces).lowercased()
                let v = l[l.index(after: idx)...].trimmingCharacters(in: .whitespaces)
                headers[k] = v
            }
        }
        let contentLen = headers["content-length"].flatMap(Int.init) ?? 0
        while buf.count - hEnd < contentLen {
            let n = recv(fd, &tmp, tmp.count, 0)
            if n <= 0 { break }
            buf.append(contentsOf: tmp[..<n])
        }
        let body = buf.subdata(in: hEnd..<min(buf.count, hEnd + contentLen))

        let pathOnly = target.split(separator: "?", maxSplits: 1).first.map(String.init) ?? target
        var query: [String: String] = [:]
        if let qi = target.firstIndex(of: "?") {
            let qStr = target[target.index(after: qi)...]
            for pair in qStr.split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1)
                if kv.count == 2 {
                    query[String(kv[0])] = String(kv[1]).removingPercentEncoding ?? String(kv[1])
                }
            }
        }

        if method == "GET" && pathOnly == "/mailbox-credentials" {
            // Brief sleep ensures concurrent room opens truly race into coalescing.
            usleep(50_000)
            lock.lock()
            mintCount += 1
            lastOrigin = headers["origin"]
            tokenSeq += 1
            let tok = "tok-\(tokenSeq)"
            validTokens.insert(tok)
            let ttl = ttlSeconds
            lock.unlock()
            sendJSON(fd, status: 200, reason: "OK", obj: ["token": tok, "ttl": ttl])
            return
        }

        guard let auth = headers["authorization"], auth.hasPrefix("Bearer ") else {
            sendJSON(fd, status: 401, reason: "Unauthorized", obj: ["error": "missing token"])
            return
        }
        let bearer = String(auth.dropFirst("Bearer ".count))
        var reject401 = false
        lock.lock()
        if force401Once {
            force401Once = false
            reject401 = true
        } else if !validTokens.contains(bearer) {
            reject401 = true
        }
        lock.unlock()
        if reject401 {
            sendJSON(fd, status: 401, reason: "Unauthorized", obj: ["error": "invalid token"])
            return
        }

        let comps = pathOnly.split(separator: "/").map(String.init)
        guard comps.count == 5, comps[0] == "mailbox", comps[1] == "v1", comps[2] == "rooms", comps[4] == "messages" else {
            sendJSON(fd, status: 404, reason: "Not Found", obj: ["error": "not found"])
            return
        }
        let room = comps[3].removingPercentEncoding ?? comps[3]

        if method == "POST" {
            lock.lock()
            let seq = (seqByRoom[room] ?? 0) + 1
            seqByRoom[room] = seq
            messagesByRoom[room, default: []].append((seq, body.base64EncodedString()))
            lock.unlock()
            sendJSON(fd, status: 201, reason: "Created", obj: ["seq": String(seq)])
            return
        }
        if method == "GET" {
            let after = query["after"].flatMap(UInt64.init)
            let before = query["before"].flatMap(UInt64.init)
            let limit = max(1, min(query["limit"].flatMap(Int.init) ?? 50, 500))
            lock.lock()
            let list = messagesByRoom[room] ?? []
            let ov = oldestOverrideByRoom[room]
            lock.unlock()
            if list.isEmpty {
                sendJSON(fd, status: 200, reason: "OK", obj: ["messages": [], "has_more": false, "oldest_seq": "0", "latest_seq": "0"])
                return
            }
            let oldest = ov ?? list.first!.seq
            let latest = list.last!.seq
            var filtered: [(seq: UInt64, payload: String)]
            if let a = after {
                filtered = list.filter { $0.seq > a }
            } else if let b = before {
                filtered = list.filter { $0.seq < b }
            } else {
                filtered = list
            }
            let hasMore = filtered.count > limit
            let page: [(seq: UInt64, payload: String)]
            if before != nil {
                page = Array(filtered.suffix(limit))
            } else {
                page = Array(filtered.prefix(limit))
            }
            let msgs = page.map { ["seq": String($0.seq), "payload": $0.payload] }
            sendJSON(fd, status: 200, reason: "OK", obj: [
                "messages": msgs,
                "has_more": hasMore,
                "oldest_seq": String(oldest),
                "latest_seq": String(latest),
            ])
            return
        }
        sendJSON(fd, status: 405, reason: "Method Not Allowed", obj: ["error": "method"])
    }
}

// MARK: - Helpers

private func waitForEvent(
    _ stream: AsyncStream<RoomEvent>,
    timeoutSeconds: TimeInterval = 5,
    where predicate: @escaping @Sendable (RoomEvent) -> Bool
) async -> RoomEvent? {
    final class Box: @unchecked Sendable {
        let lock = NSLock()
        var cont: CheckedContinuation<RoomEvent?, Never>?
        var reader: Task<Void, Never>?
        var timer: Task<Void, Never>?
        func finish(_ value: RoomEvent?, fromReader: Bool) {
            lock.lock()
            let c = cont
            cont = nil
            let r = reader
            let t = timer
            reader = nil
            timer = nil
            lock.unlock()
            if !fromReader { r?.cancel() }
            t?.cancel()
            c?.resume(returning: value)
        }
    }
    return await withCheckedContinuation { cont in
        let box = Box()
        box.lock.lock()
        box.cont = cont
        box.lock.unlock()
        let reader = Task {
            for await ev in stream {
                if Task.isCancelled { break }
                if predicate(ev) {
                    box.finish(ev, fromReader: true)
                    return
                }
            }
            box.finish(nil, fromReader: true)
        }
        let timer = Task {
            try? await Task.sleep(nanoseconds: UInt64(timeoutSeconds * 1_000_000_000))
            box.finish(nil, fromReader: false)
        }
        box.lock.lock()
        if box.cont != nil {
            box.reader = reader
            box.timer = timer
            box.lock.unlock()
        } else {
            box.lock.unlock()
            timer.cancel()
        }
    }
}

final class IntegrationUpgradeTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        testIgnoreSigPipeProcessWide()
    }

    // Item 1 + Item 6: Unicast dskey isolation & verified peer public keys
    func testUnicastDirectIsolationAndPeerPublicKeys() async throws {
        let relay = try MockWsRelay()
        defer { relay.stop() }
        let cfg = try NamespaceConfig(namespace: "org.example.unicast/v1")
        let sec = try RoomSecret.generate()
        let idA = try HybridIdentity.generate(config: cfg)
        let idB = try HybridIdentity.generate(config: cfg)
        let idC = try HybridIdentity.generate(config: cfg)

        let (roomA, streamA) = try await Room.connect(RoomOptions(wsUrl: relay.wsUrl, config: cfg, secret: sec, identity: idA, ipPrivacy: .wsOnly))
        let (roomB, streamB) = try await Room.connect(RoomOptions(wsUrl: relay.wsUrl, config: cfg, secret: sec, identity: idB, ipPrivacy: .wsOnly))
        let (roomC, streamC) = try await Room.connect(RoomOptions(wsUrl: relay.wsUrl, config: cfg, secret: sec, identity: idC, ipPrivacy: .wsOnly))
        defer { Task { await roomA.close(); await roomB.close(); await roomC.close() } }

        let pidA = await roomA.peerId
        let pidB = await roomB.peerId
        let pidC = await roomC.peerId

        let expectedBEd = try idB.edPub()
        let expectedBMl = try idB.mldsaPub()

        // Wait until A verifies B and C and check peerVerified carries publicKeys.
        var sawBKeysFromEvent: PeerPublicKeys?
        var verifiedSet = Set<String>()
        for _ in 0..<2 {
            let ev = await waitForEvent(streamA) { e in
                if case .peerVerified = e { return true }
                return false
            }
            if case .peerVerified(let p, _, let pks, _) = ev {
                verifiedSet.insert(p)
                if p == pidB { sawBKeysFromEvent = pks }
            }
        }
        XCTAssertEqual(verifiedSet, Set([pidB, pidC]))
        XCTAssertEqual(sawBKeysFromEvent?.ed25519, expectedBEd)
        XCTAssertEqual(sawBKeysFromEvent?.mldsa65, expectedBMl)
        let bPks = await roomA.peerPublicKeys(peerId: pidB)
        let bIdent = await roomA.peerIdentity(peerId: pidB)
        XCTAssertEqual(bPks?.ed25519, expectedBEd)
        XCTAssertEqual(bPks?.mldsa65, expectedBMl)
        XCTAssertEqual(bIdent?.publicKeys.ed25519, expectedBEd)

        // Ensure B and C have verified A as well.
        _ = await waitForEvent(streamB) { if case .peerVerified(let p, _, _, _) = $0 { return p == pidA }; return false }
        _ = await waitForEvent(streamC) { if case .peerVerified(let p, _, _, _) = $0 { return p == pidA }; return false }

        // Missing/unverified peer throws peerNotFound.
        do {
            try await roomA.sendJson(["k": "v"], to: "00000000000000000000000000000000")
            XCTFail("expected Ap2pError.peerNotFound")
        } catch Ap2pError.peerNotFound {
            // expected
        }

        // Send unicast JSON & binary from A -> B, then a group broadcast marker from A -> all.
        let secretBin = Data([0xde, 0xad, 0xbe, 0xef, 0x42, 0x99])
        try await roomA.sendJson(["direct": "for-b-only"], to: pidB)
        try await roomA.sendBinary(secretBin, to: pidB)
        try await roomA.sendJson(["broadcast": "all-marker"])

        let bMsg = await waitForEvent(streamB) {
            if case .message(_, let json) = $0 { return json.contains("for-b-only") }
            return false
        }
        XCTAssertNotNil(bMsg)

        let bBin = await waitForEvent(streamB) {
            if case .binary(_, let d) = $0 { return d == secretBin }
            return false
        }
        XCTAssertNotNil(bBin)

        // C must see the broadcast marker without ever seeing the direct JSON or binary.
        var cSawDirect = false
        var cSawBroadcast = false
        let deadline = Date().addingTimeInterval(5)
        while Date() < deadline && !cSawBroadcast {
            let ev = await waitForEvent(streamC, timeoutSeconds: 2) {
                switch $0 {
                case .message, .binary: return true
                default: return false
                }
            }
            guard let ev else { break }
            switch ev {
            case .message(_, let json):
                if json.contains("for-b-only") { cSawDirect = true }
                if json.contains("all-marker") { cSawBroadcast = true }
            case .binary(_, let d):
                if d == secretBin { cSawDirect = true }
            default:
                break
            }
        }
        XCTAssertTrue(cSawBroadcast, "C should receive group broadcast")
        XCTAssertFalse(cSawDirect, "C must never receive A->B unicast frames")
    }

    // Item 4: Mailbox bucket/seq metadata, cursor persistence, monotonic setCursor, and paged replay + gap
    func testMailboxEnvelopeCursorsAndReplayPaging() async throws {
        let srv = try MockIntegrationMailboxServer()
        defer { srv.stop() }
        let cfg = try NamespaceConfig(namespace: "org.example.mbx-cursor/v1")
        let sec = try RoomSecret.generate()
        let provider = OpenMintMailboxTokenProvider()

        let c1 = try MailboxClient(baseUrl: srv.url, config: cfg, secret: sec, tokenProvider: provider)
        _ = try await c1.depositJson(["n": 1])
        _ = try await c1.depositJson(["n": 2])
        _ = try await c1.depositJson(["n": 3])
        _ = try await c1.depositJson(["n": 4])

        let envelopes = try await c1.pollMessages()
        XCTAssertEqual(envelopes.count, 4)
        XCTAssertEqual(envelopes.map(\.seq), ["1", "2", "3", "4"])
        let bucket = envelopes[0].bucket
        XCTAssertFalse(bucket.isEmpty)

        // Export cursors -> fresh client skips already-read items.
        let savedCursors = try await c1.exportCursorsJSON()
        let c2 = try MailboxClient(baseUrl: srv.url, config: cfg, secret: sec, tokenProvider: provider, cursorsJSON: savedCursors)
        let rerun = try await c2.pollMessages()
        XCTAssertTrue(rerun.isEmpty, "restored cursor must skip already-read messages")

        // New deposit is received with seq 5.
        _ = try await c1.depositJson(["n": 5])
        let next = try await c2.pollMessages()
        XCTAssertEqual(next.map(\.seq), ["5"])

        // Paged replay forward & backward without moving poll cursor.
        let p1 = try await c2.replay(bucket: bucket, after: "0", limit: 2)
        XCTAssertEqual(p1.items.map(\.seq), ["1", "2"])
        XCTAssertTrue(p1.hasMore)
        XCTAssertFalse(p1.gap)

        let pBack = try await c2.replay(bucket: bucket, before: "5", limit: 2)
        XCTAssertEqual(pBack.items.map(\.seq), ["3", "4"])

        // Gap detection when oldest_seq > after + 1.
        if let roomKey = srv.knownRooms().first {
            srv.setOldestOverride(room: roomKey, oldest: 10)
            let gapPage = try await c2.replay(bucket: bucket, after: "2", limit: 2)
            XCTAssertTrue(gapPage.gap)
        } else {
            XCTFail("expected stored room key")
        }

        // Manual cursor advance is monotonic (setting lower seq is a no-op).
        let c3 = try MailboxClient(baseUrl: srv.url, config: cfg, secret: sec, tokenProvider: provider)
        try await c3.setCursor(bucket: bucket, seq: "4")
        try await c3.setCursor(bucket: bucket, seq: "1")
        let tail = try await c3.pollMessages()
        XCTAssertEqual(tail.map(\.seq), ["5"])
    }

    // Item 5: Shared token provider sends Origin, coalesces 15 rooms into 1 mint, refreshes on expiry and 401
    func testSharedMailboxTokenProviderOriginCoalesceExpiryAnd401() async throws {
        let srv = try MockIntegrationMailboxServer()
        defer { srv.stop() }
        let cfg = try NamespaceConfig(namespace: "org.example.mbx-tok/v1")
        let origin = "https://app.example.invalid"
        let provider = OpenMintMailboxTokenProvider(originHeader: origin, renewBeforeSeconds: 1)

        let clients = try (0..<15).map { _ in
            try MailboxClient(
                baseUrl: srv.url,
                config: cfg,
                secret: try RoomSecret.generate(),
                originHeader: origin,
                tokenProvider: provider
            )
        }

        // All 15 concurrent room deposits must coalesce into a single mint request.
        try await withThrowingTaskGroup(of: String.self) { group in
            for (i, c) in clients.enumerated() {
                group.addTask { try await c.depositJson(["room": i]) }
            }
            for try await _ in group {}
        }
        XCTAssertEqual(srv.getMintCount(), 1, "15 concurrent rooms must coalesce to 1 mint")
        XCTAssertEqual(srv.getLastOrigin(), origin, "mint request must send Origin header")

        // Server rejects next call with 401 -> client invalidates, re-mints once, and succeeds.
        srv.triggerNext401()
        _ = try await clients[0].depositJson(["after": 401])
        XCTAssertEqual(srv.getMintCount(), 2, "HTTP 401 must trigger exactly one re-mint")

        // Short TTL expiry causes refresh before next call.
        srv.setTtlSeconds(0)
        let expiringProvider = OpenMintMailboxTokenProvider(originHeader: origin, renewBeforeSeconds: 5)
        let cExp = try MailboxClient(baseUrl: srv.url, config: cfg, secret: try RoomSecret.generate(), tokenProvider: expiringProvider)
        _ = try await cExp.depositJson(["t": 1])
        _ = try await cExp.depositJson(["t": 2])
        XCTAssertEqual(srv.getMintCount(), 4, "expired token must refresh on subsequent call")
    }

    // Item 7: HybridIdentity.fromKeySeeds matches raw CryptoKit Ed25519 + ML-DSA-65 public keys
    func testFromKeySeedsMatchesCryptoKitKeys() throws {
        var edSeed = Data(count: 32)
        var mlSeed = Data(count: 32)
        for i in 0..<32 {
            edSeed[i] = UInt8(i &+ 1)
            mlSeed[i] = UInt8(i &+ 0x41)
        }
        let edPriv = try Curve25519.Signing.PrivateKey(rawRepresentation: edSeed)
        let id = try HybridIdentity.fromKeySeeds(edSeed: edSeed, mldsaSeed: mlSeed)
        XCTAssertEqual(try id.edPub(), edPriv.publicKey.rawRepresentation)

        // Compare base64url helper too.
        let id2 = try HybridIdentity.fromKeySeedsBase64Url(
            edSeedBase64Url: base64UrlEncode(edSeed),
            mldsaSeedBase64Url: base64UrlEncode(mlSeed)
        )
        XCTAssertEqual(try id2.edPub(), try id.edPub())
        XCTAssertEqual(try id2.mldsaPub(), try id.mldsaPub())
        XCTAssertEqual(try id2.fingerprint().hex, try id.fingerprint().hex)

        // Verify SHA-256(ed_pub || mldsa_pub) fingerprint matches byte-for-byte.
        var combined = Data()
        combined.append(try id.edPub())
        combined.append(try id.mldsaPub())
        let expectedHex = SHA256.hash(data: combined).map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(try id.fingerprint().hex, expectedHex)

#if canImport(CryptoKit)
        if #available(macOS 26.0, iOS 26.0, *) {
            let mlPriv = try MLDSA65.PrivateKey(seedRepresentation: mlSeed, publicKey: nil)
            XCTAssertEqual(try id.mldsaPub(), mlPriv.publicKey.rawRepresentation)
        }
#endif
    }

    // Items 8 & 9: Relay error surfaces code and pauses reconnect until wake(); transient close auto-reconnects
    func testRelayErrorAndAutoReconnectWithWake() async throws {
        let relay = try MockWsRelay()
        defer { relay.stop() }
        let cfg = try NamespaceConfig(namespace: "org.example.reconn/v1")
        let sec = try RoomSecret.generate()

        // 1) Fatal relay error ("room-full") surfaces code and halts retries until wake().
        relay.setNextJoinError(code: "room-full", message: "room is at capacity")
        let (rErr, sErr) = try await Room.connect(RoomOptions(wsUrl: relay.wsUrl, config: cfg, secret: sec, ipPrivacy: .wsOnly))
        defer { Task { await rErr.close() } }
        let errEv = await waitForEvent(sErr) {
            if case .relayError = $0 { return true }
            return false
        }
        if case .relayError(let code, let msg, let idx) = errEv {
            XCTAssertEqual(code, "room-full")
            XCTAssertEqual(msg, "room is at capacity")
            XCTAssertEqual(idx, 0)
        } else {
            XCTFail("expected relayError event, got \(String(describing: errEv))")
        }
        let joinsAfterFatal = relay.currentJoinCount()
        try await Task.sleep(nanoseconds: 800_000_000)
        XCTAssertEqual(relay.currentJoinCount(), joinsAfterFatal, "fatal relay error must pause reconnect retries")

        // wake() clears fatal state and reconnects successfully.
        await rErr.wake()
        let joinedAfterWake = await waitForEvent(sErr) {
            if case .connectionStatus(.joined) = $0 { return true }
            return false
        }
        XCTAssertNotNil(joinedAfterWake)

        // 2) Transient socket drop auto-reconnects and resumes encrypted messaging.
        let (rB, sB) = try await Room.connect(RoomOptions(wsUrl: relay.wsUrl, config: cfg, secret: sec, ipPrivacy: .wsOnly))
        defer { Task { await rB.close() } }
        let rErrPid = await rErr.peerId
        _ = await waitForEvent(sB) { if case .peerVerified(let p, _, _, _) = $0 { return p == rErrPid }; return false }

        relay.dropClient(peerId: rErrPid)
        let sawLeft = await waitForEvent(sB) {
            if case .peerLeft(let p) = $0 { return p == rErrPid }
            return false
        }
        XCTAssertNotNil(sawLeft, "peer B should observe peer-left on drop")
        let sawReconn = await waitForEvent(sErr) {
            if case .connectionStatus(.reconnecting) = $0 { return true }
            return false
        }
        XCTAssertNotNil(sawReconn)
        let sawRejoined = await waitForEvent(sErr) {
            if case .connectionStatus(.joined) = $0 { return true }
            return false
        }
        XCTAssertNotNil(sawRejoined)

        _ = await waitForEvent(sB) { if case .peerVerified(let p, _, _, _) = $0 { return p == rErrPid }; return false }
        try await rB.sendJson(["after": "reconnect"])
        let resumedMsg = await waitForEvent(sErr) {
            if case .message(_, let json) = $0 { return json.contains("reconnect") }
            return false
        }
        XCTAssertNotNil(resumedMsg)
    }

    // Items 10 & 11: Peer transport transitions & 22 concurrent async rooms
    func testPeerTransportTransitionsAndConcurrentAsyncRooms() async throws {
        let relay = try MockWsRelay()
        defer { relay.stop() }
        let cfg = try NamespaceConfig(namespace: "org.example.transport/v1")
        let sec = try RoomSecret.generate()

        final class MockAdapter: RtcPeerAdapter, @unchecked Sendable {
            let callbacks: RtcCallbacks
            init(_ cb: RtcCallbacks) { self.callbacks = cb }
            func createOffer() { callbacks.onLocalOffer("v=0") }
            func createAnswer(remoteSdp: String) { callbacks.onLocalAnswer("v=0") }
            func setRemoteAnswer(remoteSdp: String) {}
            func addIceCandidate(_ candidate: IceCandidatePayload?) {}
            func sendText(_ text: String) {}
            func sendBinary(_ data: Data) {}
            func close() {}
        }

        final class AdapterBox: @unchecked Sendable {
            private let lock = NSLock()
            private var map: [String: MockAdapter] = [:]
            func set(_ key: String, _ a: MockAdapter) { lock.lock(); map[key] = a; lock.unlock() }
            func get(_ key: String) -> MockAdapter? { lock.lock(); defer { lock.unlock() }; return map[key] }
        }
        let box = AdapterBox()
        let factory: RtcFactory = { remote, _, _, _, cb in
            let a = MockAdapter(cb)
            box.set(remote, a)
            return a
        }

        let (rA, sA) = try await Room.connect(RoomOptions(wsUrl: relay.wsUrl, config: cfg, secret: sec, ipPrivacy: .trustedDirect, hasTurnServers: true, rtcFactory: factory))
        let (rB, _) = try await Room.connect(RoomOptions(wsUrl: relay.wsUrl, config: cfg, secret: sec, ipPrivacy: .trustedDirect, hasTurnServers: true, rtcFactory: factory))
        defer { Task { await rA.close(); await rB.close() } }

        let pidB = await rB.peerId
        _ = await waitForEvent(sA) { if case .peerVerified(let p, _, _, _) = $0 { return p == pidB }; return false }
        let initial = await rA.peerTransport(peerId: pidB)
        XCTAssertEqual(initial, .signaling)

        // Open DC -> relayed_rtc (since trustedDirect defaults allowsDirect=false).
        box.get(pidB)?.callbacks.onDcOpen()
        let toRelayed = await waitForEvent(sA) {
            if case .peerTransportChanged(let p, let t) = $0 { return p == pidB && t == .relayedRtc }
            return false
        }
        XCTAssertNotNil(toRelayed)
        let afterOpen = await rA.peerTransport(peerId: pidB)
        XCTAssertEqual(afterOpen, .relayedRtc)

        // Close DC -> back to signaling.
        box.get(pidB)?.callbacks.onDcClosed()
        let toSig = await waitForEvent(sA) {
            if case .peerTransportChanged(let p, let t) = $0 { return p == pidB && t == .signaling }
            return false
        }
        XCTAssertNotNil(toSig)

        // 22 concurrent rooms open cleanly via non-blocking async WS I/O.
        var rooms: [Room] = []
        for _ in 0..<22 {
            let (r, _) = try await Room.connect(RoomOptions(wsUrl: relay.wsUrl, config: cfg, secret: try RoomSecret.generate(), ipPrivacy: .wsOnly))
            rooms.append(r)
        }
        XCTAssertEqual(rooms.count, 22)
        for r in rooms { await r.close() }
    }
}
