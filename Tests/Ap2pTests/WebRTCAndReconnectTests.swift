import XCTest
import Foundation
import CryptoKit
@testable import Ap2p
#if canImport(Ap2pWebRTC)
import Ap2pWebRTC
#endif

#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

func testConfigureNoSigPipe(_ fd: Int32) {
    #if canImport(Darwin)
    guard fd >= 0 else { return }
    var yes: Int32 = 1
    _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
    #endif
}

private let _ignoreSigPipeOnce: Void = {
    #if canImport(Darwin)
    _ = signal(SIGPIPE, SIG_IGN)
    #endif
}()

func testIgnoreSigPipeProcessWide() {
    _ = _ignoreSigPipeOnce
}

private final class SwitchableTcpForwarder: @unchecked Sendable {
    enum Mode {
        case forward
        case stall
    }

    private var listenFd: Int32
    private let targetPort: UInt16
    let port: UInt16
    private let lock = NSLock()
    private var mode: Mode = .forward
    private var accepting = true
    private var stopped = false
    private var activeFds: [Int32] = []

    private static func bindAndListen(port: UInt16) throws -> (Int32, UInt16) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Ap2pError.transport("socket failed") }
        testConfigureNoSigPipe(fd)
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
#if canImport(Darwin)
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
#else
                Glibc.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
#endif
            }
        }
        guard rc == 0, listen(fd, 64) == 0 else {
            close(fd)
            throw Ap2pError.transport("bind/listen failed")
        }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        return (fd, UInt16(bigEndian: bound.sin_port))
    }

    init(targetPort: UInt16) throws {
        self.targetPort = targetPort
        let (fd, p) = try Self.bindAndListen(port: 0)
        self.listenFd = fd
        self.port = p
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in self?.acceptLoop(fd: fd) }
    }

    func setMode(_ m: Mode) {
        lock.lock()
        mode = m
        lock.unlock()
    }

    func refuseConnections() {
        lock.lock()
        guard accepting && !stopped else { lock.unlock(); return }
        accepting = false
        let lfd = listenFd
        listenFd = -1
        let fds = activeFds
        activeFds.removeAll()
        lock.unlock()
        if lfd >= 0 { close(lfd) }
        for f in fds {
            shutdown(f, SHUT_RDWR)
            close(f)
        }
    }

    func resumeAccepting() throws {
        lock.lock()
        guard !accepting && !stopped else { lock.unlock(); return }
        lock.unlock()
        let (fd, _) = try Self.bindAndListen(port: port)
        lock.lock()
        if stopped {
            lock.unlock()
            close(fd)
            return
        }
        listenFd = fd
        accepting = true
        lock.unlock()
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in self?.acceptLoop(fd: fd) }
    }

    func cutAll() {
        lock.lock()
        let fds = activeFds
        activeFds.removeAll()
        lock.unlock()
        for f in fds {
            shutdown(f, SHUT_RDWR)
            close(f)
        }
    }

    func stop() {
        lock.lock()
        guard !stopped else { lock.unlock(); return }
        stopped = true
        let lfd = listenFd
        listenFd = -1
        let fds = activeFds
        activeFds.removeAll()
        lock.unlock()
        for f in fds {
            shutdown(f, SHUT_RDWR)
            close(f)
        }
        if lfd >= 0 { close(lfd) }
    }

    deinit { stop() }

    private func track(_ fd: Int32) {
        lock.lock(); activeFds.append(fd); lock.unlock()
    }

    private func untrack(_ fd: Int32) {
        lock.lock(); activeFds.removeAll { $0 == fd }; lock.unlock()
    }

    private func acceptLoop(fd: Int32) {
        while true {
            let cfd = accept(fd, nil, nil)
            if cfd < 0 { break }
            testConfigureNoSigPipe(cfd)
            lock.lock()
            let isStopped = stopped || !accepting
            let curMode = mode
            lock.unlock()
            if isStopped {
                close(cfd)
                break
            }
            track(cfd)
            if curMode == .stall {
                // Keep socket open without sending any response to simulate a stalled handshake.
                continue
            }
            let up = socket(AF_INET, SOCK_STREAM, 0)
            guard up >= 0 else { untrack(cfd); close(cfd); continue }
            testConfigureNoSigPipe(up)
            var taddr = sockaddr_in()
            taddr.sin_family = sa_family_t(AF_INET)
            taddr.sin_port = targetPort.bigEndian
            taddr.sin_addr.s_addr = inet_addr("127.0.0.1")
            let crc = withUnsafePointer(to: &taddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    connect(up, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if crc != 0 {
                untrack(cfd)
                close(up)
                close(cfd)
                continue
            }
            track(up)
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.pump(from: cfd, to: up)
            }
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.pump(from: up, to: cfd)
            }
        }
    }

    private func pump(from src: Int32, to dst: Int32) {
        var buf = [UInt8](repeating: 0, count: 16_384)
        while true {
            let n = recv(src, &buf, buf.count, 0)
            if n <= 0 { break }
            var off = 0
            while off < n {
                let s = buf.withUnsafeBytes { raw -> Int in
                    send(dst, raw.baseAddress!.advanced(by: off), n - off, 0)
                }
                if s <= 0 { break }
                off += s
            }
        }
        shutdown(src, SHUT_RDWR)
        shutdown(dst, SHUT_RDWR)
        untrack(src)
        untrack(dst)
        close(src)
        close(dst)
    }
}

private final class SimpleRelay: @unchecked Sendable {
    private let listenFd: Int32
    let port: UInt16
    var wsUrl: String { "ws://127.0.0.1:\(port)/ws" }
    private let lock = NSLock()
    private var stopped = false
    private var clients: [String: (fd: Int32, room: String, sendLock: NSLock)] = [:]
    private var rooms: [String: [String]] = [:]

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
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
#if canImport(Darwin)
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
#else
                Glibc.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
#endif
            }
        }
        guard rc == 0, listen(fd, 64) == 0 else {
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
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in self?.acceptLoop() }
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
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in self?.handleClient(cfd) }
        }
    }

    private func readExact(_ fd: Int32, _ n: Int) -> Data? {
        var out = Data(capacity: n)
        var buf = [UInt8](repeating: 0, count: min(n, 4096))
        while out.count < n {
            let r = recv(fd, &buf, min(buf.count, n - out.count), 0)
            if r <= 0 { return nil }
            out.append(contentsOf: buf[..<r])
        }
        return out
    }

    private func sendText(_ fd: Int32, _ sendLock: NSLock, _ text: String) {
        let payload = Data(text.utf8)
        var frame = Data([0x81])
        if payload.count < 126 {
            frame.append(UInt8(payload.count))
        } else if payload.count < 65_536 {
            frame.append(126)
            frame.append(UInt8((payload.count >> 8) & 0xff))
            frame.append(UInt8(payload.count & 0xff))
        } else {
            frame.append(127)
            let n = UInt64(payload.count)
            for s in stride(from: 56, through: 0, by: -8) {
                frame.append(UInt8((n >> s) & 0xff))
            }
        }
        frame.append(payload)
        sendLock.lock()
        defer { sendLock.unlock() }
        frame.withUnsafeBytes { raw in
            var off = 0
            while off < raw.count {
                let s = send(fd, raw.baseAddress!.advanced(by: off), raw.count - off, 0)
                if s <= 0 { break }
                off += s
            }
        }
    }

    private func handleClient(_ fd: Int32) {
        var head = Data()
        let sep = Data("\r\n\r\n".utf8)
        var b: UInt8 = 0
        while head.count < 16_384 {
            if recv(fd, &b, 1, 0) <= 0 { close(fd); return }
            head.append(b)
            if head.count >= 4 && head.suffix(4) == sep { break }
        }
        let headerStr = String(decoding: head, as: UTF8.self)
        var wsKey = ""
        for line in headerStr.split(separator: "\r\n") {
            let parts = line.split(separator: ":", maxSplits: 1)
            if parts.count == 2 && parts[0].trimmingCharacters(in: .whitespaces).lowercased() == "sec-websocket-key" {
                wsKey = parts[1].trimmingCharacters(in: .whitespaces)
            }
        }
        guard !wsKey.isEmpty else { close(fd); return }
        let acceptVal = Data(Insecure.SHA1.hash(data: Data((wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").utf8))).base64EncodedString()
        let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: \(acceptVal)\r\n\r\n"
        _ = resp.withCString { ptr in send(fd, ptr, strlen(ptr), 0) }

        let sendLock = NSLock()
        var myPeer: String?
        var myRoom: String?
        defer {
            if let p = myPeer, let r = myRoom {
                var notify: [(Int32, NSLock)] = []
                lock.lock()
                if clients[p]?.fd == fd {
                    clients.removeValue(forKey: p)
                    rooms[r]?.removeAll { $0 == p }
                    notify = (rooms[r] ?? []).compactMap { clients[$0].map { ($0.fd, $0.sendLock) } }
                }
                lock.unlock()
                if let d = try? JSONSerialization.data(withJSONObject: ["t": "peer-left", "peer": p]) {
                    let s = String(decoding: d, as: UTF8.self)
                    for (tfd, tlock) in notify { sendText(tfd, tlock, s) }
                }
            }
            close(fd)
        }

        while true {
            guard let h = readExact(fd, 2) else { return }
            let opcode = h[0] & 0x0f
            let masked = (h[1] & 0x80) != 0
            var plen = Int(h[1] & 0x7f)
            if plen == 126 {
                guard let ext = readExact(fd, 2) else { return }
                plen = (Int(ext[0]) << 8) | Int(ext[1])
            } else if plen == 127 {
                guard let ext = readExact(fd, 8) else { return }
                var v: UInt64 = 0
                for byte in ext { v = (v << 8) | UInt64(byte) }
                guard v <= 1_048_576 else { return }
                plen = Int(v)
            }
            let mask = masked ? readExact(fd, 4) : nil
            guard var payload = plen > 0 ? readExact(fd, plen) : Data() else { return }
            if let m = mask {
                for i in 0..<payload.count { payload[i] ^= m[i & 3] }
            }
            if opcode == 0x08 { return }
            guard opcode == 0x01,
                  let obj = (try? JSONSerialization.jsonObject(with: payload)) as? [String: Any],
                  let t = obj["t"] as? String else { continue }
            switch t {
            case "join":
                guard let rm = obj["room"] as? String, let pr = obj["peer"] as? String else { continue }
                myPeer = pr; myRoom = rm
                var existing: [String] = []
                var notify: [(Int32, NSLock)] = []
                lock.lock()
                existing = (rooms[rm] ?? []).filter { $0 != pr }
                notify = existing.compactMap { clients[$0].map { ($0.fd, $0.sendLock) } }
                clients[pr] = (fd: fd, room: rm, sendLock: sendLock)
                if !(rooms[rm]?.contains(pr) ?? false) {
                    rooms[rm, default: []].append(pr)
                }
                lock.unlock()
                if let d = try? JSONSerialization.data(withJSONObject: ["t": "peers", "peers": existing]) {
                    sendText(fd, sendLock, String(decoding: d, as: UTF8.self))
                }
                if let d = try? JSONSerialization.data(withJSONObject: ["t": "peer-joined", "peer": pr]) {
                    let s = String(decoding: d, as: UTF8.self)
                    for (tfd, tlock) in notify { sendText(tfd, tlock, s) }
                }
            case "signal":
                guard let pr = myPeer, let to = obj["to"] as? String, let pl = obj["payload"] else { continue }
                lock.lock()
                let tgt = clients[to]
                lock.unlock()
                if let tgt, let d = try? JSONSerialization.data(withJSONObject: ["t": "signal", "from": pr, "payload": pl]) {
                    sendText(tgt.fd, tgt.sendLock, String(decoding: d, as: UTF8.self))
                }
            case "ping":
                sendText(fd, sendLock, "{\"t\":\"pong\"}")
            case "leave":
                return
            default:
                break
            }
        }
    }
}

private func findClosedLocalPort() throws -> UInt16 {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw Ap2pError.transport("socket failed") }
    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    _ = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
#if canImport(Darwin)
            Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
#else
            Glibc.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
#endif
        }
    }
    var bound = sockaddr_in()
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &bound) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
    }
    let port = UInt16(bigEndian: bound.sin_port)
    close(fd)
    return port
}

private func nextEvent(
    _ stream: AsyncStream<RoomEvent>,
    timeoutSeconds: TimeInterval = 5.0,
    where predicate: @escaping @Sendable (RoomEvent) -> Bool
) async -> RoomEvent? {
    await withTaskGroup(of: RoomEvent?.self) { group in
        group.addTask {
            for await ev in stream {
                if predicate(ev) { return ev }
            }
            return nil
        }
        group.addTask {
            try? await Task.sleep(nanoseconds: UInt64(timeoutSeconds * 1_000_000_000))
            return nil
        }
        let first = await group.next() ?? nil
        group.cancelAll()
        return first
    }
}

final class WebRTCAndReconnectTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        testIgnoreSigPipeProcessWide()
    }

    func testWssRefusedAndDnsFailFast() async throws {
        let cfg = try NamespaceConfig(namespace: "org.example.wss-fastfail/v1")
        let sec = try RoomSecret.generate()
        let closedPort = try findClosedLocalPort()

        let t0 = Date()
        do {
            let (r, _) = try await Room.connect(RoomOptions(
                wsUrl: "wss://127.0.0.1:\(closedPort)/ws",
                config: cfg,
                secret: sec,
                autoReconnect: false
            ))
            await r.close()
            XCTFail("expected wss refused port to fail")
        } catch {
            let dt = Date().timeIntervalSince(t0)
            XCTAssertLessThan(dt, 3.0, "wss:// connection refused must fail fast, took \(dt)s")
        }

        let t1 = Date()
        do {
            let (r, _) = try await Room.connect(RoomOptions(
                wsUrl: "wss://no-such-host.invalid/ws",
                config: cfg,
                secret: sec,
                autoReconnect: false
            ))
            await r.close()
            XCTFail("expected wss invalid host to fail")
        } catch {
            let dt = Date().timeIntervalSince(t1)
            XCTAssertLessThan(dt, 3.0, "wss:// DNS failure must fail fast, took \(dt)s")
        }
    }

    func testWakeCancelsStalledInFlightConnect() async throws {
        let relay = try SimpleRelay()
        defer { relay.stop() }
        let fwd = try SwitchableTcpForwarder(targetPort: relay.port)
        defer { fwd.stop() }

        let cfg = try NamespaceConfig(namespace: "org.example.wake-stall/v1")
        let sec = try RoomSecret.generate()
        let (room, stream) = try await Room.connect(RoomOptions(
            wsUrl: "ws://127.0.0.1:\(fwd.port)/ws",
            config: cfg,
            secret: sec,
            ipPrivacy: .wsOnly,
            allowCleartext: true
        ))
        defer { Task { await room.close() } }

        let initial = await nextEvent(stream, timeoutSeconds: 3.0) {
            if case .connectionStatus(.joined(let a, _)) = $0 { return a == 1 }
            return false
        }
        XCTAssertNotNil(initial)

        // Switch forwarder to stall mode and cut the active socket so reconnect hangs in-flight.
        fwd.setMode(.stall)
        fwd.cutAll()
        try await Task.sleep(nanoseconds: 1_200_000_000)

        // Now restore forwarding and call wake() — must cancel stalled dial and rejoin fast (< 2.5s).
        fwd.setMode(.forward)
        let t0 = Date()
        await room.wake()
        let rejoined = await nextEvent(stream, timeoutSeconds: 2.5) {
            if case .connectionStatus(.joined(let a, _)) = $0 { return a == 1 }
            return false
        }
        XCTAssertNotNil(rejoined, "wake() must cancel stalled in-flight connect and rejoin quickly")
        XCTAssertLessThan(Date().timeIntervalSince(t0), 2.5)
    }

#if os(macOS)
    func testWssOutageRecoveryWithAndWithoutWake() async throws {
        // Generate an ephemeral self-signed CA + leaf cert for 127.0.0.1.
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ap2p-wss-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let caKey = tmpDir.appendingPathComponent("ca.key").path
        let caCert = tmpDir.appendingPathComponent("ca.pem").path
        let caDer = tmpDir.appendingPathComponent("ca.der").path
        let caCfg = tmpDir.appendingPathComponent("ca.cnf").path
        let srvKey = tmpDir.appendingPathComponent("srv.key").path
        let srvCsr = tmpDir.appendingPathComponent("srv.csr").path
        let srvCert = tmpDir.appendingPathComponent("srv.pem").path
        let srvExt = tmpDir.appendingPathComponent("srv.ext").path

        try Data("""
        [req]
        distinguished_name = dn
        prompt = no
        x509_extensions = v3_ca
        [dn]
        CN = ap2p-wss-test-ca
        [v3_ca]
        basicConstraints = critical,CA:TRUE
        keyUsage = critical,keyCertSign,cRLSign
        """.utf8).write(to: URL(fileURLWithPath: caCfg))

        try Data("""
        basicConstraints = critical,CA:FALSE
        keyUsage = critical,digitalSignature,keyEncipherment
        extendedKeyUsage = serverAuth
        subjectAltName = IP:127.0.0.1,DNS:localhost
        """.utf8).write(to: URL(fileURLWithPath: srvExt))

        func runOpenssl(_ args: [String]) throws {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
            p.arguments = args
            p.standardOutput = Pipe(); p.standardError = Pipe()
            try p.run(); p.waitUntilExit()
            XCTAssertEqual(p.terminationStatus, 0, "openssl failed: \(args.joined(separator: " "))")
        }

        try runOpenssl(["req", "-x509", "-sha256", "-newkey", "rsa:2048",
                        "-keyout", caKey, "-out", caCert, "-days", "1", "-nodes", "-config", caCfg])
        try runOpenssl(["x509", "-in", caCert, "-outform", "DER", "-out", caDer])
        try runOpenssl(["req", "-sha256", "-newkey", "rsa:2048",
                        "-keyout", srvKey, "-out", srvCsr, "-nodes", "-subj", "/CN=127.0.0.1"])
        try runOpenssl(["x509", "-req", "-sha256", "-in", srvCsr, "-CA", caCert, "-CAkey", caKey,
                        "-CAcreateserial", "-out", srvCert, "-days", "1", "-extfile", srvExt])

        let derData = try Data(contentsOf: URL(fileURLWithPath: caDer))
        let anchorCert = try XCTUnwrap(SecCertificateCreateWithData(nil, derData as CFData))

        let relay = try SimpleRelay()
        defer { relay.stop() }

        // Wrap SimpleRelay with a local Python TLS terminator.
        let tlsScript = """
        import socket, ssl, sys, threading
        cert, key, target_port = sys.argv[1], sys.argv[2], int(sys.argv[3])
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', 0))
        srv.listen(64)
        print(srv.getsockname()[1], flush=True)
        def pipe(a, b):
            try:
                while True:
                    d = a.recv(16384)
                    if not d: break
                    b.sendall(d)
            except Exception:
                pass
            finally:
                for s in (a, b):
                    try: s.close()
                    except Exception: pass
        def handle(raw):
            try:
                cli = ctx.wrap_socket(raw, server_side=True)
                up = socket.create_connection(('127.0.0.1', target_port), timeout=5)
                threading.Thread(target=pipe, args=(cli, up), daemon=True).start()
                threading.Thread(target=pipe, args=(up, cli), daemon=True).start()
            except Exception:
                try: raw.close()
                except Exception: pass
        while True:
            raw, _ = srv.accept()
            threading.Thread(target=handle, args=(raw,), daemon=True).start()
        """
        let tlsProc = Process()
        tlsProc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        tlsProc.arguments = ["python3", "-c", tlsScript, srvCert, srvKey, String(relay.port)]
        let outPipe = Pipe()
        tlsProc.standardOutput = outPipe
        tlsProc.standardError = Pipe()
        try tlsProc.run()
        defer { if tlsProc.isRunning { tlsProc.terminate() }; tlsProc.waitUntilExit() }

        var portLine = Data()
        while let ch = try outPipe.fileHandleForReading.read(upToCount: 1), !ch.isEmpty {
            if ch[0] == 0x0a { break }
            portLine.append(ch)
        }
        let tlsPort = try XCTUnwrap(UInt16(String(decoding: portLine, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)))

        let fwd = try SwitchableTcpForwarder(targetPort: tlsPort)
        defer { fwd.stop() }

        let cfg = try NamespaceConfig(namespace: "org.example.wss-outage/v1")
        let sec = try RoomSecret.generate()
        var opts = RoomOptions(
            wsUrl: "wss://127.0.0.1:\(fwd.port)/ws",
            config: cfg,
            secret: sec,
            ipPrivacy: .wsOnly,
            autoReconnect: true
        )
        opts.pinnedAnchorCerts = [anchorCert]
        let (room, stream) = try await Room.connect(opts)
        defer { Task { await room.close() } }

        let joined1 = await nextEvent(stream, timeoutSeconds: 4.0) {
            if case .connectionStatus(.joined(let a, _)) = $0 { return a == 1 }
            return false
        }
        XCTAssertNotNil(joined1)

        // 1) Refused wss:// connections for ~1.5s, then accepting again WITHOUT calling wake().
        // Must recover automatically via backoff in << 30s.
        fwd.refuseConnections()
        try await Task.sleep(nanoseconds: 1_500_000_000)
        let tRefuse = Date()
        try fwd.resumeAccepting()
        let joinedAfterRefuse = await nextEvent(stream, timeoutSeconds: 6.0) {
            if case .connectionStatus(.joined(let a, _)) = $0 { return a == 1 }
            return false
        }
        XCTAssertNotNil(joinedAfterRefuse, "wss:// temporary refusal must recover via backoff << 30s without wake()")
        XCTAssertLessThan(Date().timeIntervalSince(tRefuse), 6.0)

        // 2) Stalled wss:// TLS handshake, then accepting again WITH wake().
        // Must cancel the stuck in-flight TLS attempt and rejoin fast (< 2.5s).
        fwd.setMode(.stall)
        fwd.cutAll()
        try await Task.sleep(nanoseconds: 1_200_000_000)
        fwd.setMode(.forward)
        let tWake = Date()
        await room.wake()
        let joinedAfterWake = await nextEvent(stream, timeoutSeconds: 2.5) {
            if case .connectionStatus(.joined(let a, _)) = $0 { return a == 1 }
            return false
        }
        XCTAssertNotNil(joinedAfterWake, "wake() must cancel stalled in-flight wss:// connect and rejoin fast")
        XCTAssertLessThan(Date().timeIntervalSince(tWake), 2.5)
    }
#endif

#if canImport(Ap2pWebRTC)
    func testTrustedDirectRealWebRTCConverges20Of20WithSingleOffer() async throws {
        let relay = try SimpleRelay()
        defer { relay.stop() }
        let cfg = try NamespaceConfig(namespace: "org.example.webrtc-stress/v1")
        let dummyTurn = [WebRTCIceServer(urls: ["turn:127.0.0.1:3478"], username: "u", credential: "p")]

        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            var createCalls = 0
            var relayOnlyValues: [Bool] = []
            var offerCalls = 0
            var answerCalls = 0
            func recordCreate(_ relayOnly: Bool) { lock.lock(); createCalls += 1; relayOnlyValues.append(relayOnly); lock.unlock() }
            func recordOffer() { lock.lock(); offerCalls += 1; lock.unlock() }
            func recordAnswer() { lock.lock(); answerCalls += 1; lock.unlock() }
        }

        final class CountingAdapter: RtcPeerAdapter, @unchecked Sendable {
            let inner: RtcPeerAdapter
            let counter: Counter
            init(inner: RtcPeerAdapter, counter: Counter) {
                self.inner = inner
                self.counter = counter
            }
            func createOffer() { counter.recordOffer(); inner.createOffer() }
            func createAnswer(remoteSdp: String) { counter.recordAnswer(); inner.createAnswer(remoteSdp: remoteSdp) }
            func setRemoteAnswer(remoteSdp: String) { inner.setRemoteAnswer(remoteSdp: remoteSdp) }
            func addIceCandidate(_ candidate: IceCandidatePayload?) { inner.addIceCandidate(candidate) }
            func sendText(_ text: String) { inner.sendText(text) }
            func sendBinary(_ data: Data) { inner.sendBinary(data) }
            func close() { inner.close() }
        }

        for iter in 0..<20 {
            let sec = try RoomSecret.generate()
            let baseFactory = makeWebRTCRtcFactory(iceServers: { dummyTurn })
            let cA = Counter()
            let cB = Counter()
            let fA: RtcFactory = { remote, label, relayOnly, iceRestart, cb in
                cA.recordCreate(relayOnly)
                return CountingAdapter(inner: baseFactory(remote, label, relayOnly, iceRestart, cb), counter: cA)
            }
            let fB: RtcFactory = { remote, label, relayOnly, iceRestart, cb in
                cB.recordCreate(relayOnly)
                return CountingAdapter(inner: baseFactory(remote, label, relayOnly, iceRestart, cb), counter: cB)
            }

            let idA = "0000000000000000000000000000\(String(format: "%04x", iter * 2))"
            let idB = "0000000000000000000000000000\(String(format: "%04x", iter * 2 + 1))"

            let (rA, sA) = try await Room.connect(RoomOptions(
                wsUrl: relay.wsUrl,
                config: cfg,
                secret: sec,
                peerId: idA,
                ipPrivacy: .trustedDirect,
                hasTurnServers: true,
                allowCleartext: true,
                rtcFactory: fA,
                allowsDirect: { _, _ in true }
            ))
            let (rB, sB) = try await Room.connect(RoomOptions(
                wsUrl: relay.wsUrl,
                config: cfg,
                secret: sec,
                peerId: idB,
                ipPrivacy: .trustedDirect,
                hasTurnServers: true,
                allowCleartext: true,
                rtcFactory: fB,
                allowsDirect: { _, _ in true }
            ))

            let aDirect = await nextEvent(sA, timeoutSeconds: 8.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idB && t == .directRtc }
                return false
            }
            let bDirect = await nextEvent(sB, timeoutSeconds: 8.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idA && t == .directRtc }
                return false
            }
            XCTAssertNotNil(aDirect, "iter \(iter): offerer failed to reach directRtc")
            XCTAssertNotNil(bDirect, "iter \(iter): answerer failed to reach directRtc")

            try await rA.sendJson(["iter": iter])
            let gotMsg = await nextEvent(sB, timeoutSeconds: 4.0) {
                if case .message(_, let json) = $0 { return json.contains("\(iter)") }
                return false
            }
            XCTAssertNotNil(gotMsg, "iter \(iter): message over directRtc failed")

            XCTAssertEqual(cA.createCalls, 1, "iter \(iter): offerer must create exactly 1 PC, got \(cA.createCalls)")
            XCTAssertEqual(cA.relayOnlyValues, [false], "iter \(iter): offerer must start direct (relayOnly=false)")
            XCTAssertEqual(cA.offerCalls, 1, "iter \(iter): offerer must create exactly 1 offer, got \(cA.offerCalls)")
            XCTAssertEqual(cB.createCalls, 1, "iter \(iter): answerer must create exactly 1 PC, got \(cB.createCalls)")
            XCTAssertEqual(cB.relayOnlyValues, [false], "iter \(iter): answerer must start direct (relayOnly=false)")
            XCTAssertEqual(cB.answerCalls, 1, "iter \(iter): answerer must create exactly 1 answer, got \(cB.answerCalls)")

            await rA.close()
            await rB.close()
        }
    }

    func testDirectTrustWithdrawAndRegrantEmitsTransportEventsBothRoles() async throws {
        let relay = try SimpleRelay()
        defer { relay.stop() }
        let cfg = try NamespaceConfig(namespace: "org.example.trust-events-rtc/v1")

        for xIsOfferer in [true, false] {
            let sec = try RoomSecret.generate()
            let idX = xIsOfferer ? "0000000000000000000000000000001a" : "0000000000000000000000000000002b"
            let idY = xIsOfferer ? "0000000000000000000000000000002b" : "0000000000000000000000000000001a"
            let factory = makeWebRTCRtcFactory(iceServers: { [] })

            let (rX, sX) = try await Room.connect(RoomOptions(
                wsUrl: relay.wsUrl,
                config: cfg,
                secret: sec,
                peerId: idX,
                ipPrivacy: .trustedDirect,
                hasTurnServers: false,
                allowCleartext: true,
                rtcFactory: factory,
                allowsDirect: { _, _ in true }
            ))
            let (rY, sY) = try await Room.connect(RoomOptions(
                wsUrl: relay.wsUrl,
                config: cfg,
                secret: sec,
                peerId: idY,
                ipPrivacy: .trustedDirect,
                hasTurnServers: false,
                allowCleartext: true,
                rtcFactory: factory,
                allowsDirect: { _, _ in true }
            ))

            let xInitSig = await nextEvent(sX, timeoutSeconds: 8.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idY && t == .signaling }
                return false
            }
            XCTAssertNotNil(xInitSig, "xIsOfferer=\(xIsOfferer): X missing initial signaling event")
            let xInitDir = await nextEvent(sX, timeoutSeconds: 8.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idY && t == .directRtc }
                return false
            }
            XCTAssertNotNil(xInitDir, "xIsOfferer=\(xIsOfferer): X missing initial directRtc event")
            let yInitSig = await nextEvent(sY, timeoutSeconds: 8.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idX && t == .signaling }
                return false
            }
            XCTAssertNotNil(yInitSig, "xIsOfferer=\(xIsOfferer): Y missing initial signaling event")
            let yInitDir = await nextEvent(sY, timeoutSeconds: 8.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idX && t == .directRtc }
                return false
            }
            XCTAssertNotNil(yInitDir, "xIsOfferer=\(xIsOfferer): Y missing initial directRtc event")

            // Withdraw direct trust on X -> both sides must emit .signaling and report .signaling.
            await rX.setPeerDirectTrust(peerId: idY, trusted: false)
            let xDownSig = await nextEvent(sX, timeoutSeconds: 5.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idY && t == .signaling }
                return false
            }
            XCTAssertNotNil(xDownSig, "xIsOfferer=\(xIsOfferer): X missing signaling event on trust withdraw")
            let yDownSig = await nextEvent(sY, timeoutSeconds: 5.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idX && t == .signaling }
                return false
            }
            XCTAssertNotNil(yDownSig, "xIsOfferer=\(xIsOfferer): Y missing signaling event on trust withdraw")
            let txDown = await rX.peerTransport(peerId: idY)
            let tyDown = await rY.peerTransport(peerId: idX)
            XCTAssertEqual(txDown, .signaling)
            XCTAssertEqual(tyDown, .signaling)

            // Wait past restart cooldown window, then re-grant trust on X -> both sides emit .directRtc.
            try await Task.sleep(nanoseconds: 700_000_000)
            await rX.setPeerDirectTrust(peerId: idY, trusted: true)
            let xUpDir = await nextEvent(sX, timeoutSeconds: 8.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idY && t == .directRtc }
                return false
            }
            XCTAssertNotNil(xUpDir, "xIsOfferer=\(xIsOfferer): X missing directRtc event on trust regrant")
            let yUpDir = await nextEvent(sY, timeoutSeconds: 8.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idX && t == .directRtc }
                return false
            }
            XCTAssertNotNil(yUpDir, "xIsOfferer=\(xIsOfferer): Y missing directRtc event on trust regrant")
            let txUp = await rX.peerTransport(peerId: idY)
            let tyUp = await rY.peerTransport(peerId: idX)
            XCTAssertEqual(txUp, .directRtc)
            XCTAssertEqual(tyUp, .directRtc)

            try await rX.sendJson(["retrust": xIsOfferer])
            let gotRetrust = await nextEvent(sY, timeoutSeconds: 4.0) {
                if case .message(_, let json) = $0 { return json.contains("retrust") }
                return false
            }
            XCTAssertNotNil(gotRetrust)
            await rX.close()
            await rY.close()
        }
    }
#endif

    func testDirectTrustWithdrawAndRegrantMockBothRoles() async throws {
        let offerSdp = "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\na=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaa\r\na=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\na=setup:actpass\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.1\r\na=candidate:1 1 udp 2122260223 198.51.100.1 54321 typ host\r\n"
        let ansSdp = "v=0\r\no=- 2 1 IN IP4 198.51.100.2\r\ns=-\r\nt=0 0\r\na=ice-ufrag:bbbb\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbb\r\na=fingerprint:sha-256 20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F\r\na=setup:active\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.2\r\na=candidate:1 1 udp 2122260223 198.51.100.2 54322 typ host\r\n"

        final class MockRtc: RtcPeerAdapter, @unchecked Sendable {
            let cb: RtcCallbacks
            let offerSdp: String
            let ansSdp: String
            let lock = NSLock()
            var closed = false
            weak var paired: MockRtc?
            weak var hub: MockHub?
            let owner: String
            let remote: String

            init(owner: String, remote: String, hub: MockHub, offerSdp: String, ansSdp: String, cb: RtcCallbacks) {
                self.owner = owner; self.remote = remote; self.hub = hub
                self.offerSdp = offerSdp; self.ansSdp = ansSdp; self.cb = cb
                hub.set(owner: owner, remote: remote, adapter: self)
            }
            func createOffer() { cb.onLocalOffer(offerSdp) }
            func createAnswer(remoteSdp: String) {
                let peer = hub?.pair(owner: owner, remote: remote, adapter: self)
                cb.onLocalAnswer(ansSdp)
                DispatchQueue.global().asyncAfter(deadline: .now() + 0.02) { [weak self, weak peer] in
                    guard let self else { return }
                    self.lock.lock(); let c = self.closed; self.lock.unlock()
                    guard !c else { return }
                    self.cb.onDcOpen()
                    if let peer { self.hub?.openIfCurrent(owner: self.remote, remote: self.owner, expected: peer) }
                }
            }
            func setRemoteAnswer(remoteSdp: String) {}
            func addIceCandidate(_ candidate: IceCandidatePayload?) {}
            func sendText(_ text: String) {}
            func sendBinary(_ data: Data) {}
            func close() {
                lock.lock(); let was = closed; closed = true; let peer = paired; paired = nil; lock.unlock()
                if !was { hub?.removeAndNotifyPeer(owner: owner, remote: remote, adapter: self, paired: peer) }
            }
        }
        final class MockHub: @unchecked Sendable {
            let lock = NSLock()
            var map: [String: MockRtc] = [:]
            func set(owner: String, remote: String, adapter: MockRtc) {
                lock.lock(); map["\(owner)->\(remote)"] = adapter; lock.unlock()
            }
            func pair(owner: String, remote: String, adapter: MockRtc) -> MockRtc? {
                lock.lock(); let peer = map["\(remote)->\(owner)"]; lock.unlock()
                guard let peer else { return nil }
                peer.lock.lock(); let pc = peer.closed; peer.lock.unlock()
                guard !pc else { return nil }
                adapter.lock.lock(); adapter.paired = peer; adapter.lock.unlock()
                peer.lock.lock(); peer.paired = adapter; peer.lock.unlock()
                return peer
            }
            func removeAndNotifyPeer(owner: String, remote: String, adapter: MockRtc, paired: MockRtc?) {
                lock.lock()
                if map["\(owner)->\(remote)"] === adapter { map.removeValue(forKey: "\(owner)->\(remote)") }
                lock.unlock()
                guard let peer = paired else { return }
                DispatchQueue.global().asyncAfter(deadline: .now() + 0.005) { [weak self, weak peer] in
                    guard let self, let peer else { return }
                    self.lock.lock()
                    let stillCurrent = self.map["\(remote)->\(owner)"] === peer
                    self.lock.unlock()
                    guard stillCurrent else { return }
                    peer.lock.lock(); let c = peer.closed; peer.lock.unlock()
                    if !c { peer.cb.onDcClosed() }
                }
            }
            func openIfCurrent(owner: String, remote: String, expected: MockRtc) {
                lock.lock(); let stillCurrent = map["\(owner)->\(remote)"] === expected; lock.unlock()
                guard stillCurrent else { return }
                expected.lock.lock(); let c = expected.closed; expected.lock.unlock()
                if !c { expected.cb.onDcOpen() }
            }
        }

        let relay = try SimpleRelay()
        defer { relay.stop() }
        let cfg = try NamespaceConfig(namespace: "org.example.trust-events-mock/v1")

        for xIsOfferer in [true, false] {
            let hub = MockHub()
            let sec = try RoomSecret.generate()
            let idX = xIsOfferer ? "0000000000000000000000000000001a" : "0000000000000000000000000000002b"
            let idY = xIsOfferer ? "0000000000000000000000000000002b" : "0000000000000000000000000000001a"
            let mk: (String) -> RtcFactory = { owner in
                { remote, _, _, _, cb in MockRtc(owner: owner, remote: remote, hub: hub, offerSdp: offerSdp, ansSdp: ansSdp, cb: cb) }
            }
            let (rX, sX) = try await Room.connect(RoomOptions(
                wsUrl: relay.wsUrl, config: cfg, secret: sec, peerId: idX,
                ipPrivacy: .trustedDirect, hasTurnServers: false, allowCleartext: true,
                rtcFactory: mk(idX), allowsDirect: { _, _ in true }
            ))
            let (rY, sY) = try await Room.connect(RoomOptions(
                wsUrl: relay.wsUrl, config: cfg, secret: sec, peerId: idY,
                ipPrivacy: .trustedDirect, hasTurnServers: false, allowCleartext: true,
                rtcFactory: mk(idY), allowsDirect: { _, _ in true }
            ))

            let mx1 = await nextEvent(sX, timeoutSeconds: 4.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idY && t == .signaling }; return false
            }
            XCTAssertNotNil(mx1)
            let mx2 = await nextEvent(sX, timeoutSeconds: 4.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idY && t == .directRtc }; return false
            }
            XCTAssertNotNil(mx2)
            let my1 = await nextEvent(sY, timeoutSeconds: 4.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idX && t == .signaling }; return false
            }
            XCTAssertNotNil(my1)
            let my2 = await nextEvent(sY, timeoutSeconds: 4.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idX && t == .directRtc }; return false
            }
            XCTAssertNotNil(my2)

            await rX.setPeerDirectTrust(peerId: idY, trusted: false)
            let mx3 = await nextEvent(sX, timeoutSeconds: 4.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idY && t == .signaling }; return false
            }
            XCTAssertNotNil(mx3)
            let my3 = await nextEvent(sY, timeoutSeconds: 4.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idX && t == .signaling }; return false
            }
            XCTAssertNotNil(my3)

            try await Task.sleep(nanoseconds: 700_000_000)
            await rX.setPeerDirectTrust(peerId: idY, trusted: true)
            let mx4 = await nextEvent(sX, timeoutSeconds: 4.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idY && t == .directRtc }; return false
            }
            XCTAssertNotNil(mx4)
            let my4 = await nextEvent(sY, timeoutSeconds: 4.0) {
                if case .peerTransportChanged(let p, let t) = $0 { return p == idX && t == .directRtc }; return false
            }
            XCTAssertNotNil(my4)
            await rX.close()
            await rY.close()
        }
    }
}
