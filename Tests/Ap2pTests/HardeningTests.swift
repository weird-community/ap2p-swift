import XCTest
import Foundation
import Security
@testable import Ap2p

private final class MockByteStream: ByteStream, @unchecked Sendable {
    var data: Data
    init(_ bytes: Data) { self.data = bytes }
    func writeAll(_ d: Data) throws {}
    func readExact(_ len: Int, maxBytes: Int) throws -> Data {
        guard len >= 0 && len <= maxBytes && data.count >= len else { throw Ap2pError.transport("eof") }
        let out = Data(data.prefix(len))
        data.removeFirst(len)
        return out
    }
    func readUntil(_ needle: Data, maxBytes: Int) throws -> Data {
        guard let range = data.range(of: needle) else { throw Ap2pError.transport("eof") }
        let out = Data(data[..<range.upperBound])
        guard out.count <= maxBytes else { throw Ap2pError.transport("too long") }
        data.removeSubrange(..<range.upperBound)
        return out
    }
    func readRest(maxBytes: Int) throws -> Data {
        let out = data; data.removeAll(); return out
    }
    func clearReadTimeout() {}
    func setIoTimeout(seconds: Int) {}
    func close() {}
}

final class HardeningTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        testIgnoreSigPipeProcessWide()
    }

    func testRedactedFormattingAndDispose() async throws {
        let cfg = try NamespaceConfig(namespace: "org.example.swift/v1")
        let sec = try RoomSecret.generate()
        let id = try HybridIdentity.generate(config: cfg)
        let bundle = PrivateBundle.generate()
        XCTAssertEqual(String(describing: sec), "<redacted>")
        XCTAssertEqual(String(reflecting: sec), "<redacted>")
        XCTAssertEqual(String(describing: id), "<redacted>")
        XCTAssertEqual(String(describing: bundle), "<redacted>")
        XCTAssertEqual(String(describing: SessionOpenOutcome.opened(Data("secret".utf8))), "SessionOpenOutcome.opened(<redacted>)")
        XCTAssertFalse(String(describing: RoomEvent.message(from: "a", payloadJSON: "secret-json")).contains("secret-json"))
        XCTAssertFalse(String(describing: RoomEvent.binary(from: "a", data: Data("secret-bin".utf8))).contains("secret-bin"))
        let mbx = try MailboxClient(baseUrl: "https://example.invalid", config: cfg, secret: sec, token: "tok-secret")
        XCTAssertEqual(String(describing: mbx), "<redacted>")
        XCTAssertEqual(Array(Mirror(reflecting: mbx).children).count, 0)
        await mbx.dispose()
        sec.dispose()
        XCTAssertThrowsError(try sec.toBase64Url())
    }

    func testKeychainAndFileCustodyAntiRollbackAndSlotBinding() throws {
        let cfg = try NamespaceConfig(namespace: "org.example.swift-cust/v1", storagePrefix: "acme-swift")
        let aliceB = PrivateBundle.generate()
        let bobB = PrivateBundle.generate()
        let bobPub = try bobB.publicBundleJSON()
        let alice = try Session.begin(config: cfg, me: aliceB, theirBundleJSON: bobPub, context: "ctx")

        let mem = InMemoryKeychainBackend()
        let kc = try KeychainCustody(config: cfg, backend: mem)
        XCTAssertEqual(String(describing: kc), "<redacted>")
        XCTAssertEqual(Array(Mirror(reflecting: kc).children).count, 0)
        let g = SealedStateGuard()
        _ = try kc.sealAndSave(id: "s1", session: alice, guard: g, plaintext: Data("m1".utf8), theirBundleJSON: bobPub, context: "ctx")
        let gen1Blob = try mem.get(service: "acme-swift.ap2p", account: "session:s1")!
        _ = try kc.sealAndSave(id: "s1", session: alice, guard: g, plaintext: Data("m2".utf8), theirBundleJSON: bobPub, context: "ctx")
        let latest = try SealedStateGuard.withExpected(generation: try g.lastGeneration()!, saveToken: try g.lastSaveToken()!)
        try mem.set(service: "acme-swift.ap2p", account: "session:s1", data: gen1Blob)
        XCTAssertThrowsError(try kc.loadSession(id: "s1", expected: latest))
        // Slot mismatch rejected
        let wrongSlot = SealedStateGuard.forSlot("session:other")
        XCTAssertThrowsError(try kc.loadSession(id: "s1", expected: wrongSlot))

        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ap2p-swift-fc-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let fc = try FileCustody(directory: dir, config: cfg)
        XCTAssertEqual(String(describing: fc), "<redacted>")
        XCTAssertEqual(Array(Mirror(reflecting: fc).children).count, 0)
        let dirPerms = (try FileManager.default.attributesOfItem(atPath: dir.path)[.posixPermissions] as! Int) & 0o777
        XCTAssertEqual(dirPerms, 0o700)

        let g2 = SealedStateGuard()
        _ = try fc.saveSession(id: "../s2", session: alice, guard: g2)
        let keyUrl = dir.appendingPathComponent("\(sha256Hex("acme-swift")).key")
        let sealedUrl = dir.appendingPathComponent("\(sha256Hex("../s2")).sealed")
        XCTAssertTrue(FileManager.default.fileExists(atPath: keyUrl.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: sealedUrl.path))
        let perms = (try FileManager.default.attributesOfItem(atPath: keyUrl.path)[.posixPermissions] as! Int) & 0o777
        XCTAssertEqual(perms, 0o600)
        _ = try fc.loadSession(id: "../s2", expected: g2)

        // Permissive keyfile rejected
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: keyUrl.path)
        XCTAssertThrowsError(try FileCustody(directory: dir, config: cfg))
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keyUrl.path)

        // Permissive directory rejected
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dir.path)
        XCTAssertThrowsError(try FileCustody(directory: dir, config: cfg))
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)

        fc.close()
        XCTAssertThrowsError(try fc.loadSession(id: "../s2", expected: g2))
    }

    func testJsonFragmentsAndChunkedValidation() throws {
        XCTAssertEqual(String(decoding: try encodeJSONFragment("hi"), as: UTF8.self), "\"hi\"")
        XCTAssertEqual(String(decoding: try encodeJSONFragment(42), as: UTF8.self), "42")
        XCTAssertEqual(String(decoding: try encodeJSONFragment(true), as: UTF8.self), "true")
        XCTAssertEqual(String(decoding: try encodeJSONFragment(NSNull()), as: UTF8.self), "null")
        XCTAssertThrowsError(try encodeJSONFragment(Double.nan))
        XCTAssertThrowsError(try encodeJSONFragment(Double.infinity))

        XCTAssertThrowsError(try readChunkedBody(sock: MockByteStream(Data("-5\r\n".utf8))))
        XCTAssertThrowsError(try readChunkedBody(sock: MockByteStream(Data("zzzz\r\n".utf8))))
        XCTAssertThrowsError(try readChunkedBody(sock: MockByteStream(Data("10000000\r\n".utf8)), maxBytes: 1024))
        let ok = try readChunkedBody(sock: MockByteStream(Data("5\r\nhello\r\n0\r\n\r\n".utf8)))
        XCTAssertEqual(ok, Data("hello".utf8))
    }

    func testUrlAndTransportSecurityValidation() throws {
        XCTAssertThrowsError(try ParsedURL.parseProxy(""))
        XCTAssertThrowsError(try ParsedURL.parseProxy("ftp://127.0.0.1:21"))
        XCTAssertThrowsError(try ParsedURL.parseProxy("socks5://127.0.0.1:99999"))
        XCTAssertThrowsError(try ParsedURL.parse("http://example.com\r\nInjected: 1/"))
        XCTAssertEqual(try ParsedURL.parseProxy("socks5://127.0.0.1").port, 1080)
        XCTAssertEqual(try ParsedURL.parseProxy("http://127.0.0.1").port, 8080)
        XCTAssertEqual(try ParsedURL.parse("http://[::1]:8080/ws").host, "::1")

        XCTAssertThrowsError(try checkTransportSecurity(try ParsedURL.parse("ws://relay.example.com/ws"), allowCleartext: false))
        XCTAssertThrowsError(try checkTransportSecurity(try ParsedURL.parse("http://relay.example.com/"), allowCleartext: false))
        XCTAssertNoThrow(try checkTransportSecurity(try ParsedURL.parse("ws://127.0.0.1:8080/ws"), allowCleartext: false))
        XCTAssertThrowsError(try checkTransportSecurity(try ParsedURL.parse("ws://abc.onion/ws"), allowCleartext: false))
        XCTAssertNoThrow(try checkTransportSecurity(try ParsedURL.parse("ws://abc.onion/ws"), allowCleartext: false, hasProxy: true))
        XCTAssertNoThrow(try checkTransportSecurity(try ParsedURL.parse("wss://relay.example.com/ws"), allowCleartext: false))
        XCTAssertNoThrow(try checkTransportSecurity(try ParsedURL.parse("ws://relay.example.com/ws"), allowCleartext: true))
    }

    func testSocks5DomainAtyp0x03Proxy() throws {
        // Start local target HTTP server.
        let targetFd = socket(AF_INET, SOCK_STREAM, 0)
        testConfigureNoSigPipe(targetFd)
        var yes: Int32 = 1
        setsockopt(targetFd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var tAddr = sockaddr_in()
        tAddr.sin_family = sa_family_t(AF_INET); tAddr.sin_port = 0; tAddr.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &tAddr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(targetFd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        Darwin.listen(targetFd, 1)
        var tLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &tAddr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(targetFd, $0, &tLen) } }
        let targetPort = UInt16(bigEndian: tAddr.sin_port)

        let proxyFd = socket(AF_INET, SOCK_STREAM, 0)
        testConfigureNoSigPipe(proxyFd)
        setsockopt(proxyFd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var pAddr = sockaddr_in()
        pAddr.sin_family = sa_family_t(AF_INET); pAddr.sin_port = 0; pAddr.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &pAddr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(proxyFd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        Darwin.listen(proxyFd, 1)
        var pLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &pAddr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(proxyFd, $0, &pLen) } }
        let proxyPort = UInt16(bigEndian: pAddr.sin_port)

        final class Flag: @unchecked Sendable {
            private let lock = NSLock()
            private var v = false
            func set() { lock.lock(); v = true; lock.unlock() }
            func get() -> Bool { lock.lock(); defer { lock.unlock() }; return v }
        }
        let sawAtyp03 = Flag()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global().async {
            let cfd = Darwin.accept(targetFd, nil, nil)
            testConfigureNoSigPipe(cfd)
            var buf = [UInt8](repeating: 0, count: 4096)
            _ = Darwin.recv(cfd, &buf, buf.count, 0)
            let body = "{\"seq\":\"1\"}"
            let resp = "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n\(body)"
            _ = resp.withCString { Darwin.send(cfd, $0, strlen($0), 0) }
            Darwin.close(cfd); Darwin.close(targetFd)
        }
        DispatchQueue.global().async {
            defer { group.leave() }
            let cfd = Darwin.accept(proxyFd, nil, nil)
            testConfigureNoSigPipe(cfd)
            var buf = [UInt8](repeating: 0, count: 256)
            _ = Darwin.recv(cfd, &buf, 3, 0)
            let okAuth: [UInt8] = [0x05, 0x00]
            _ = Darwin.send(cfd, okAuth, 2, 0)
            let n = Darwin.recv(cfd, &buf, buf.count, 0)
            if n >= 4 && buf[3] == 0x03 { sawAtyp03.set() }
            let ufd = socket(AF_INET, SOCK_STREAM, 0)
            testConfigureNoSigPipe(ufd)
            var ua = sockaddr_in(); ua.sin_family = sa_family_t(AF_INET); ua.sin_port = targetPort.bigEndian; ua.sin_addr.s_addr = inet_addr("127.0.0.1")
            _ = withUnsafePointer(to: &ua) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(ufd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
            let okConn: [UInt8] = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
            _ = Darwin.send(cfd, okConn, 10, 0)
            let n2 = Darwin.recv(cfd, &buf, buf.count, 0)
            if n2 > 0 { _ = Darwin.send(ufd, buf, n2, 0) }
            var rbuf = [UInt8](repeating: 0, count: 4096)
            while true {
                let r = Darwin.recv(ufd, &rbuf, rbuf.count, 0)
                if r <= 0 { break }
                _ = Darwin.send(cfd, rbuf, r, 0)
            }
            Darwin.close(ufd); Darwin.close(cfd); Darwin.close(proxyFd)
        }

        let resp = try httpRequest(
            method: "POST",
            url: "http://hidden.example.invalid:\(targetPort)/mailbox/v1/rooms/r/messages",
            body: Data("hi".utf8),
            proxy: ProxyConfig(url: "socks5://127.0.0.1:\(proxyPort)"),
            allowCleartext: true
        )
        group.wait()
        XCTAssertEqual(resp.status, 201)
        XCTAssertTrue(sawAtyp03.get())
    }

#if os(macOS)
    func testNwTlsStreamHttpsLoopback() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ap2p-swift-tls-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let caKey = dir.appendingPathComponent("ca.key").path
        let caCert = dir.appendingPathComponent("ca.pem").path
        let caDer = dir.appendingPathComponent("ca.der").path
        let caCfg = dir.appendingPathComponent("ca.cnf").path
        let srvKey = dir.appendingPathComponent("server.key").path
        let srvCsr = dir.appendingPathComponent("server.csr").path
        let srvCert = dir.appendingPathComponent("server.pem").path
        let srvExt = dir.appendingPathComponent("server.ext").path

        try Data("""
        [req]
        distinguished_name = dn
        x509_extensions = ext
        prompt = no
        [dn]
        CN = Test CA
        [ext]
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

        let pyScript = """
        import http.server, ssl, sys
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = b'tls-ok'
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(('127.0.0.1', 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(sys.argv[1], sys.argv[2])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        print(srv.server_address[1], flush=True)
        srv.handle_request()
        srv.handle_request()
        """
        let srv = Process()
        srv.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        srv.arguments = ["python3", "-c", pyScript, srvCert, srvKey]
        let outPipe = Pipe()
        let errPipe = Pipe()
        srv.standardOutput = outPipe
        srv.standardError = errPipe
        try srv.run()
        defer { if srv.isRunning { srv.terminate() }; srv.waitUntilExit() }

        let handle = outPipe.fileHandleForReading
        var lineBytes = Data()
        while let ch = try handle.read(upToCount: 1), !ch.isEmpty {
            if ch[0] == 0x0a { break }
            lineBytes.append(ch)
        }
        let portLine = String(decoding: lineBytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard let port = Int(portLine) else {
            let errText = String(decoding: errPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            XCTFail("TLS server failed to start (stdout=\(portLine), stderr=\(errText))")
            return
        }

        // Positive check: pinned test CA succeeds over NwTlsStream.
        let resp = try httpRequest(
            method: "GET",
            url: "https://127.0.0.1:\(port)/ok",
            pinnedAnchorCerts: [anchorCert]
        )
        XCTAssertEqual(resp.status, 200)
        XCTAssertEqual(resp.body, Data("tls-ok".utf8))

        // Negative check: untrusted self-signed chain is rejected promptly via default trust (fail-fast).
        let start = Date()
        XCTAssertThrowsError(try NwTlsStream.connect(targetHost: "127.0.0.1", targetPort: UInt16(port))) { err in
            guard case Ap2pError.transport = err else {
                XCTFail("expected Ap2pError.transport, got \(err)")
                return
            }
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 5.0)
    }
#endif

    func testTrustedDirectDefaultDenyAndScrubber() {
        XCTAssertNil(scrubIceCandidate("candidate:1 1 udp 2122260223 192.0.2.55 54321 typ host", allowDirect: false))
        XCTAssertEqual(
            scrubIceCandidate("candidate:3 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.55 rport 54321", allowDirect: false),
            "candidate:3 1 udp 41885439 203.0.113.10 3478 typ relay raddr 0.0.0.0 rport 0"
        )
        let reg = LoopbackRtcRegistry()
        XCTAssertNil(reg.recordedRelayOnly(owner: "a", remote: "b"))
    }
}
