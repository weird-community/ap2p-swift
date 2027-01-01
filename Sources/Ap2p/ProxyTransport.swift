import Foundation
import CryptoKit
import Network
import Security
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

let kMaxHttpBodyBytes = 8 * 1024 * 1024
let kMaxWsMessageBytes = 1024 * 1024
let kMaxHeaderBytes = 32 * 1024
let kIoTimeoutSeconds = 30

struct ParsedURL: Sendable {
    let scheme: String
    let host: String
    let port: UInt16
    let user: String?
    let password: String?
    let pathAndQuery: String
    let hostWithPort: String
    let isTLS: Bool

    static func parse(_ raw: String, defaultPortOverride: UInt16? = nil) throws -> ParsedURL {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !containsControlChars(trimmed) else {
            throw Ap2pError.invalidArgument("invalid or empty URL")
        }
        guard let comps = URLComponents(string: trimmed),
              let scheme = comps.scheme?.lowercased(),
              let rawHost = comps.host, !rawHost.isEmpty else {
            throw Ap2pError.invalidArgument("invalid URL")
        }
        if containsControlChars(rawHost) {
            throw Ap2pError.invalidArgument("control character in URL host")
        }
        let user = comps.user
        let password = comps.password
        if let u = user, containsControlChars(u) {
            throw Ap2pError.invalidArgument("control character in URL username")
        }
        if let p = password, containsControlChars(p) {
            throw Ap2pError.invalidArgument("control character in URL password")
        }
        let host: String
        if rawHost.hasPrefix("[") && rawHost.hasSuffix("]") {
            host = String(rawHost.dropFirst().dropLast())
        } else {
            host = rawHost
        }
        guard !host.isEmpty, !containsControlChars(host) else {
            throw Ap2pError.invalidArgument("empty or invalid URL host")
        }
        let isTLS = scheme == "https" || scheme == "wss"
        let port: UInt16
        if let rawPort = comps.port {
            guard let exact = UInt16(exactly: rawPort), exact > 0 else {
                throw Ap2pError.invalidArgument("invalid URL port")
            }
            port = exact
        } else if let ov = defaultPortOverride {
            port = ov
        } else {
            port = isTLS ? 443 : 80
        }
        let p = comps.percentEncodedPath.isEmpty ? "/" : comps.percentEncodedPath
        let q = comps.percentEncodedQuery.map { "?\($0)" } ?? ""
        let formattedHost = host.contains(":") ? "[\(host)]" : host
        let hwp = comps.port != nil ? "\(formattedHost):\(port)" : formattedHost
        return ParsedURL(
            scheme: scheme,
            host: host,
            port: port,
            user: user,
            password: password,
            pathAndQuery: p + q,
            hostWithPort: hwp,
            isTLS: isTLS
        )
    }

    static func parseProxy(_ raw: String) throws -> ParsedURL {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !containsControlChars(trimmed) else {
            throw Ap2pError.invalidArgument("invalid or empty proxy URL")
        }
        guard let comps = URLComponents(string: trimmed),
              let scheme = comps.scheme?.lowercased() else {
            throw Ap2pError.invalidArgument("invalid proxy URL")
        }
        let defaultPort: UInt16
        switch scheme {
        case "socks5", "socks5h": defaultPort = 1080
        case "http", "https": defaultPort = 8080
        default:
            throw Ap2pError.invalidArgument("unsupported proxy scheme: \(scheme)")
        }
        return try parse(trimmed, defaultPortOverride: defaultPort)
    }
}

private func isLoopback(_ host: String) -> Bool {
    let h = host.lowercased()
    if h == "localhost" || h == "::1" || h == "127.0.0.1" { return true }
    if h.hasPrefix("127.") {
        var addr = in_addr()
        if inet_pton(AF_INET, h, &addr) == 1 { return true }
    }
    return false
}

func checkTransportSecurity(_ u: ParsedURL, allowCleartext: Bool, hasProxy: Bool = false) throws {
    let host = u.host.lowercased()
    if (host.hasSuffix(".onion") || host.hasSuffix(".onion.")) && !hasProxy {
        throw Ap2pError.transport("refusing .onion connection without a proxy (prevents local DNS leak)")
    }
    if !u.isTLS && !allowCleartext {
        if host.hasSuffix(".onion") || host.hasSuffix(".onion.") {
            return
        }
        if !isLoopback(host) {
            throw Ap2pError.transport("refusing cleartext \(u.scheme):// to non-loopback, non-.onion host (pass allowCleartext: true to override)")
        }
    }
}

private func validateHeader(_ name: String, _ value: String) throws {
    if containsControlChars(name) || containsControlChars(value) || name.isEmpty || name.contains(":") {
        throw Ap2pError.invalidArgument("invalid HTTP header")
    }
}

protocol ByteStream: AnyObject, Sendable {
    func writeAll(_ data: Data) throws
    func readExact(_ len: Int, maxBytes: Int) throws -> Data
    func readUntil(_ needle: Data, maxBytes: Int) throws -> Data
    func readRest(maxBytes: Int) throws -> Data
    func clearReadTimeout()
    func setIoTimeout(seconds: Int)
    func close()
}

extension ByteStream {
    func readExact(_ len: Int) throws -> Data {
        try readExact(len, maxBytes: kMaxHttpBodyBytes)
    }
}

final class TcpStream: ByteStream, @unchecked Sendable {
    private let stateLock = NSLock()
    private var fd: Int32
    private var closed = false
    private var buf = Data()
    private let readLock = NSLock()
    private let writeLock = NSLock()

    init(fd: Int32, timeoutSeconds: Int = kIoTimeoutSeconds) throws {
        self.fd = fd
        #if canImport(Darwin)
        var yes: Int32 = 1
        guard Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            let e = errno
            self.fd = -1
            Darwin.close(fd)
            throw Ap2pError.transport("setsockopt SO_NOSIGPIPE failed (errno \(e))")
        }
        #endif
        var tv = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    deinit { close() }

    private func currentFd() -> Int32 {
        stateLock.lock(); defer { stateLock.unlock() }
        return closed ? -1 : fd
    }

    private var ioDeadline: Date?
    private var ioPerOpCapSeconds: Int = kIoTimeoutSeconds

    func clearReadTimeout() {
        let f: Int32
        stateLock.lock()
        ioDeadline = nil
        f = closed ? -1 : fd
        stateLock.unlock()
        guard f >= 0 else { return }
        var tv = timeval(tv_sec: 0, tv_usec: 0)
        _ = Darwin.setsockopt(f, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    func setIoTimeout(seconds: Int) {
        let clamped = max(1, seconds)
        let perOp = min(max(clamped, 1), 120)
        let f: Int32
        stateLock.lock()
        ioPerOpCapSeconds = perOp
        ioDeadline = Date().addingTimeInterval(TimeInterval(clamped))
        f = closed ? -1 : fd
        stateLock.unlock()
        guard f >= 0 else { return }
        var tv = timeval(tv_sec: perOp, tv_usec: 0)
        _ = Darwin.setsockopt(f, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = Darwin.setsockopt(f, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    private func armRemainingTimeout(fd f: Int32, optName: Int32, label: String) throws {
        stateLock.lock()
        let deadline = ioDeadline
        let capSec = ioPerOpCapSeconds
        stateLock.unlock()
        guard let deadline else { return }
        let rem = deadline.timeIntervalSinceNow
        guard rem > 0 else {
            throw Ap2pError.transport("socket \(label) timed out")
        }
        let effMs = Int(min(Double(capSec) * 1000.0, max(1.0, ceil(rem * 1000.0))))
        var tv = timeval(tv_sec: effMs / 1000, tv_usec: Int32((effMs % 1000) * 1000))
        _ = Darwin.setsockopt(f, SOL_SOCKET, optName, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    func close() {
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        closed = true
        let f = fd
        fd = -1
        stateLock.unlock()
        if f >= 0 {
            Darwin.shutdown(f, SHUT_RDWR)
            Darwin.close(f)
        }
    }

    static func connectDirect(host: String, port: UInt16, timeoutSeconds: Int = kIoTimeoutSeconds) throws -> TcpStream {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        let rc = getaddrinfo(host, String(port), &hints, &res)
        guard rc == 0, let first = res else {
            throw Ap2pError.transport("DNS resolution failed for \(host)")
        }
        defer { freeaddrinfo(res) }
        var cur: UnsafeMutablePointer<addrinfo>? = first
        var lastErr: Int32 = 0
        while let ai = cur {
            let s = socket(ai.pointee.ai_family, ai.pointee.ai_socktype, ai.pointee.ai_protocol)
            if s >= 0 {
                #if canImport(Darwin)
                var yes: Int32 = 1
                if Darwin.setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size)) != 0 {
                    lastErr = errno
                    Darwin.close(s)
                    cur = ai.pointee.ai_next
                    continue
                }
                #endif
                // Non-blocking connect with poll timeout
                let flags = fcntl(s, F_GETFL, 0)
                _ = fcntl(s, F_SETFL, flags | O_NONBLOCK)
                let cr = connect(s, ai.pointee.ai_addr, ai.pointee.ai_addrlen)
                var ok = false
                if cr == 0 {
                    ok = true
                } else if errno == EINPROGRESS {
                    var pfd = pollfd(fd: s, events: Int16(POLLOUT), revents: 0)
                    let pr = poll(&pfd, 1, Int32(timeoutSeconds * 1000))
                    if pr > 0 {
                        var soErr: Int32 = 0
                        var len = socklen_t(MemoryLayout<Int32>.size)
                        if getsockopt(s, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0 && soErr == 0 {
                            ok = true
                        } else {
                            lastErr = soErr
                        }
                    } else {
                        lastErr = pr == 0 ? ETIMEDOUT : errno
                    }
                } else {
                    lastErr = errno
                }
                if ok {
                    _ = fcntl(s, F_SETFL, flags)
                    return try TcpStream(fd: s, timeoutSeconds: timeoutSeconds)
                }
                Darwin.close(s)
            }
            cur = ai.pointee.ai_next
        }
        throw Ap2pError.transport("connect failed to \(host):\(port) (errno \(lastErr))")
    }

    static func connectProxied(targetHost: String, targetPort: UInt16, proxy: ProxyConfig?) throws -> TcpStream {
        guard let proxy else {
            return try connectDirect(host: targetHost, port: targetPort)
        }
        let pu = try ParsedURL.parseProxy(proxy.url)
        let sock = try connectDirect(host: pu.host, port: pu.port)
        do {
            if pu.scheme == "socks5" || pu.scheme == "socks5h" {
                try socks5Handshake(sock: sock, host: targetHost, port: targetPort, user: pu.user, password: pu.password)
            } else if pu.scheme == "http" {
                try httpConnectHandshake(sock: sock, host: targetHost, port: targetPort, user: pu.user, password: pu.password)
            } else {
                throw Ap2pError.invalidArgument("unsupported proxy scheme: \(pu.scheme)")
            }
            return sock
        } catch {
            sock.close()
            throw error
        }
    }

    private static func socks5Handshake(sock: TcpStream, host: String, port: UInt16, user: String?, password: String?) throws {
        let hasAuth = (user != nil || password != nil)
        if hasAuth {
            try sock.writeAll(Data([0x05, 0x02, 0x00, 0x02]))
        } else {
            try sock.writeAll(Data([0x05, 0x01, 0x00]))
        }
        let greet = try sock.readExact(2)
        guard greet[0] == 0x05 else {
            throw Ap2pError.transport("SOCKS5 bad version")
        }
        if greet[1] == 0x02 {
            let u = Data((user ?? "").utf8)
            let p = Data((password ?? "").utf8)
            guard u.count <= 255, p.count <= 255 else {
                throw Ap2pError.invalidArgument("SOCKS5 credentials too long")
            }
            var auth = Data([0x01, UInt8(u.count)])
            auth.append(u)
            auth.append(UInt8(p.count))
            auth.append(p)
            try sock.writeAll(auth)
            let aresp = try sock.readExact(2)
            guard aresp[0] == 0x01 && aresp[1] == 0x00 else {
                throw Ap2pError.transport("SOCKS5 authentication failed")
            }
        } else if greet[1] != 0x00 {
            throw Ap2pError.transport("SOCKS5 rejected auth methods")
        }

        var req = Data([0x05, 0x01, 0x00])
        var v4 = in_addr()
        var v6 = in6_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            req.append(0x01)
            withUnsafeBytes(of: &v4) { req.append(contentsOf: $0) }
        } else if inet_pton(AF_INET6, host, &v6) == 1 {
            req.append(0x04)
            withUnsafeBytes(of: &v6) { req.append(contentsOf: $0) }
        } else {
            let hb = Data(host.utf8)
            guard hb.count <= 255 else {
                throw Ap2pError.invalidArgument("SOCKS5 hostname too long")
            }
            req.append(0x03)
            req.append(UInt8(hb.count))
            req.append(hb)
        }
        req.append(UInt8((port >> 8) & 0xff))
        req.append(UInt8(port & 0xff))
        try sock.writeAll(req)

        let hdr = try sock.readExact(4)
        guard hdr[0] == 0x05 && hdr[1] == 0x00 else {
            throw Ap2pError.transport("SOCKS5 connect failed (code \(hdr[1]))")
        }
        switch hdr[3] {
        case 0x01: _ = try sock.readExact(6)
        case 0x04: _ = try sock.readExact(18)
        case 0x03:
            let l = try sock.readExact(1)
            _ = try sock.readExact(Int(l[0]) + 2)
        default:
            throw Ap2pError.transport("SOCKS5 unknown ATYP \(hdr[3])")
        }
    }

    private static func httpConnectHandshake(sock: TcpStream, host: String, port: UInt16, user: String?, password: String?) throws {
        let formatted = host.contains(":") ? "[\(host)]" : host
        var req = "CONNECT \(formatted):\(port) HTTP/1.1\r\nHost: \(formatted):\(port)\r\n"
        if user != nil || password != nil {
            let creds = Data("\(user ?? ""):\(password ?? "")".utf8).base64EncodedString()
            req += "Proxy-Authorization: Basic \(creds)\r\n"
        }
        req += "\r\n"
        try sock.writeAll(Data(req.utf8))
        let head = try sock.readUntil(Data("\r\n\r\n".utf8), maxBytes: 16_384)
        let line = String(decoding: head, as: UTF8.self).components(separatedBy: "\r\n").first ?? ""
        let parts = line.split(separator: " ")
        guard parts.count >= 2, let code = Int(parts[1]), (200..<300).contains(code) else {
            throw Ap2pError.transport("HTTP CONNECT rejected: \(line)")
        }
    }

    func writeAll(_ data: Data) throws {
        writeLock.lock(); defer { writeLock.unlock() }
        try data.withUnsafeBytes { raw in
            var sent = 0
            while sent < raw.count {
                let f = currentFd()
                guard f >= 0 else { throw Ap2pError.transport("socket closed") }
                try armRemainingTimeout(fd: f, optName: SO_SNDTIMEO, label: "write")
                let n = Darwin.send(f, raw.baseAddress!.advanced(by: sent), raw.count - sent, 0)
                if n <= 0 {
                    if n < 0 && errno == EINTR { continue }
                    if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ETIMEDOUT) {
                        throw Ap2pError.transport("socket write timed out (errno \(errno))")
                    }
                    throw Ap2pError.transport("socket write failed (errno \(errno))")
                }
                sent += n
            }
        }
    }

    private func fillOnce() throws -> Bool {
        let f = currentFd()
        guard f >= 0 else { throw Ap2pError.transport("socket closed") }
        try armRemainingTimeout(fd: f, optName: SO_RCVTIMEO, label: "read")
        var tmp = [UInt8](repeating: 0, count: 16_384)
        let n = Darwin.recv(f, &tmp, tmp.count, 0)
        if n == 0 { return false }
        if n < 0 {
            if errno == EINTR { return true }
            if errno == EAGAIN || errno == EWOULDBLOCK || errno == ETIMEDOUT {
                throw Ap2pError.transport("socket read timed out (errno \(errno))")
            }
            throw Ap2pError.transport("socket read failed (errno \(errno))")
        }
        buf.append(contentsOf: tmp[0..<n])
        return true
    }

    func readExact(_ len: Int, maxBytes: Int = kMaxHttpBodyBytes) throws -> Data {
        guard len >= 0 && len <= maxBytes else {
            throw Ap2pError.transport("read length out of bounds")
        }
        readLock.lock(); defer { readLock.unlock() }
        while buf.count < len {
            if try !fillOnce() {
                throw Ap2pError.transport("unexpected EOF")
            }
        }
        let out = Data(buf.prefix(len))
        buf.removeFirst(len)
        return out
    }

    func readUntil(_ needle: Data, maxBytes: Int) throws -> Data {
        readLock.lock(); defer { readLock.unlock() }
        while true {
            if let range = buf.range(of: needle) {
                let out = Data(buf[..<range.upperBound])
                buf.removeSubrange(..<range.upperBound)
                return out
            }
            if buf.count > maxBytes {
                throw Ap2pError.transport("header exceeded \(maxBytes) bytes")
            }
            if try !fillOnce() {
                throw Ap2pError.transport("unexpected EOF")
            }
        }
    }

    func readRest(maxBytes: Int = kMaxHttpBodyBytes) throws -> Data {
        readLock.lock(); defer { readLock.unlock() }
        while try fillOnce() {
            if buf.count > maxBytes {
                throw Ap2pError.transport("response body exceeded \(maxBytes) bytes")
            }
        }
        if buf.count > maxBytes {
            throw Ap2pError.transport("response body exceeded \(maxBytes) bytes")
        }
        let out = buf
        buf.removeAll()
        return out
    }
}

/// Pure `Network.framework` TLS stream supporting SNI, TLS 1.2+, and optional SOCKS5/HTTP CONNECT proxy.
@available(macOS 14.0, iOS 17.0, *)
final class NwTlsStream: ByteStream, @unchecked Sendable {
    private let connection: NWConnection
    private let stateLock = NSLock()
    private var closed = false
    private var buf = Data()
    private let readLock = NSLock()
    private let writeLock = NSLock()
    private let timeoutSeconds: Int
    private let timeoutLock = NSLock()
    private var readTimeoutSeconds: Int?
    private var writeTimeoutSeconds: Int
    private var ioDeadline: Date?

    private init(connection: NWConnection, timeoutSeconds: Int) {
        self.connection = connection
        self.timeoutSeconds = timeoutSeconds
        self.readTimeoutSeconds = timeoutSeconds
        self.writeTimeoutSeconds = timeoutSeconds
    }

    func clearReadTimeout() {
        timeoutLock.lock()
        readTimeoutSeconds = nil
        ioDeadline = nil
        timeoutLock.unlock()
    }

    func setIoTimeout(seconds: Int) {
        let clamped = max(1, seconds)
        timeoutLock.lock()
        writeTimeoutSeconds = clamped
        readTimeoutSeconds = min(max(clamped, 1), 120)
        ioDeadline = Date().addingTimeInterval(TimeInterval(clamped))
        timeoutLock.unlock()
    }

    deinit { close() }

    private final class WaitBox: @unchecked Sendable {
        let lock = NSLock()
        var done = false
        var error: Error?
        var lastWaiting: NWError?
        var data: Data?
        var isComplete = false
    }

    static func connect(
        targetHost: String,
        targetPort: UInt16,
        sniHost: String? = nil,
        proxy: ProxyConfig? = nil,
        timeoutSeconds: Int = kIoTimeoutSeconds,
        pinnedAnchorCerts: [SecCertificate]? = nil
    ) throws -> NwTlsStream {
        guard let port = NWEndpoint.Port(rawValue: targetPort) else {
            throw Ap2pError.invalidArgument("invalid port")
        }
        let box = WaitBox()
        let tls = NWProtocolTLS.Options()
        let secOpts = tls.securityProtocolOptions
        let effectiveSni = sniHost ?? targetHost
        var v4 = in_addr()
        var v6 = in6_addr()
        if inet_pton(AF_INET, effectiveSni, &v4) != 1 && inet_pton(AF_INET6, effectiveSni, &v6) != 1 {
            sec_protocol_options_set_tls_server_name(secOpts, effectiveSni)
        }
        sec_protocol_options_set_min_tls_protocol_version(secOpts, .TLSv12)
        if let anchors = pinnedAnchorCerts {
            let queue = DispatchQueue(label: "ap2p.tls.verify")
            sec_protocol_options_set_verify_block(secOpts, { _, trust, complete in
                let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
                SecTrustSetAnchorCertificates(secTrust, anchors as CFArray)
                SecTrustSetAnchorCertificatesOnly(secTrust, true)
                var cfErr: CFError?
                let ok = SecTrustEvaluateWithError(secTrust, &cfErr)
                if !ok {
                    box.lock.lock()
                    box.error = Ap2pError.transport("TLS trust failed: \(String(describing: cfErr))")
                    box.lock.unlock()
                }
                complete(ok)
            }, queue)
        }
        let params = NWParameters(tls: tls)
        if let proxy {
            let pu = try ParsedURL.parseProxy(proxy.url)
            guard let pPort = NWEndpoint.Port(rawValue: pu.port) else {
                throw Ap2pError.invalidArgument("invalid proxy port")
            }
            let pEndpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(pu.host), port: pPort)
            var pc: ProxyConfiguration
            if pu.scheme == "socks5" || pu.scheme == "socks5h" {
                pc = ProxyConfiguration(socksv5Proxy: pEndpoint)
            } else if pu.scheme == "http" {
                pc = ProxyConfiguration(httpCONNECTProxy: pEndpoint, tlsOptions: nil)
            } else {
                throw Ap2pError.invalidArgument("unsupported proxy scheme for TLS: \(pu.scheme)")
            }
            if pu.user != nil || pu.password != nil {
                pc.applyCredential(username: pu.user ?? "", password: pu.password ?? "")
            }
            let privacyCtx = NWParameters.PrivacyContext(description: "ap2p.proxy")
            privacyCtx.proxyConfigurations = [pc]
            params.setPrivacyContext(privacyCtx)
        }

        let conn = NWConnection(host: NWEndpoint.Host(targetHost), port: port, using: params)
        let q = DispatchQueue(label: "ap2p.nw.\(UUID().uuidString)")
        let sem = DispatchSemaphore(value: 0)
        conn.stateUpdateHandler = { state in
            box.lock.lock()
            defer { box.lock.unlock() }
            if box.done { return }
            switch state {
            case .ready:
                box.done = true
                sem.signal()
            case .waiting(let err):
                box.lastWaiting = err
                if box.error == nil {
                    box.error = Ap2pError.transport("TLS/proxy connect failed: \(err)")
                }
                box.done = true
                sem.signal()
            case .failed(let err):
                box.error = Ap2pError.transport("TLS connect failed: \(err)")
                box.done = true
                sem.signal()
            case .cancelled:
                box.error = Ap2pError.transport("TLS connect cancelled")
                box.done = true
                sem.signal()
            default:
                break
            }
        }
        conn.start(queue: q)
        if sem.wait(timeout: .now() + .seconds(timeoutSeconds)) == .timedOut {
            conn.cancel()
            box.lock.lock()
            let detail = box.lastWaiting.map { " (waiting: \($0))" } ?? ""
            box.lock.unlock()
            throw Ap2pError.transport("TLS connect timed out\(detail)")
        }
        if let err = box.error {
            conn.cancel()
            throw err
        }
        return NwTlsStream(connection: conn, timeoutSeconds: timeoutSeconds)
    }

    private func ensureOpen() throws {
        stateLock.lock(); defer { stateLock.unlock() }
        if closed { throw Ap2pError.transport("TLS stream closed") }
    }

    func close() {
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        closed = true
        stateLock.unlock()
        connection.cancel()
    }

    func writeAll(_ data: Data) throws {
        writeLock.lock(); defer { writeLock.unlock() }
        try ensureOpen()
        let sem = DispatchSemaphore(value: 0)
        let box = WaitBox()
        connection.send(content: data, completion: .contentProcessed { err in
            box.lock.lock()
            if !box.done {
                box.done = true
                if let err { box.error = Ap2pError.transport("TLS write failed: \(err)") }
                sem.signal()
            }
            box.lock.unlock()
        })
        timeoutLock.lock()
        var waitSec = Double(writeTimeoutSeconds)
        if let d = ioDeadline {
            waitSec = min(waitSec, d.timeIntervalSinceNow)
        }
        timeoutLock.unlock()
        guard waitSec > 0 else {
            close()
            throw Ap2pError.transport("TLS write timed out")
        }
        if sem.wait(timeout: .now() + waitSec) == .timedOut {
            close()
            throw Ap2pError.transport("TLS write timed out")
        }
        if let err = box.error { throw err }
    }

    private func fillOnce() throws -> Bool {
        try ensureOpen()
        let sem = DispatchSemaphore(value: 0)
        let box = WaitBox()
        connection.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { data, _, isComplete, err in
            box.lock.lock()
            if !box.done {
                box.done = true
                box.data = data
                box.isComplete = isComplete
                if let err { box.error = Ap2pError.transport("TLS read failed: \(err)") }
                sem.signal()
            }
            box.lock.unlock()
        }
        timeoutLock.lock()
        let curTimeout = readTimeoutSeconds
        let curDeadline = ioDeadline
        timeoutLock.unlock()
        if let curTimeout {
            var waitSec = Double(curTimeout)
            if let curDeadline {
                waitSec = min(waitSec, curDeadline.timeIntervalSinceNow)
            }
            guard waitSec > 0 else {
                close()
                throw Ap2pError.transport("TLS read timed out")
            }
            if sem.wait(timeout: .now() + waitSec) == .timedOut {
                close()
                throw Ap2pError.transport("TLS read timed out")
            }
        } else {
            sem.wait()
        }
        if let d = box.data, !d.isEmpty {
            buf.append(d)
            return true
        }
        if box.isComplete { return false }
        if let err = box.error { throw err }
        return false
    }

    func readExact(_ len: Int, maxBytes: Int = kMaxHttpBodyBytes) throws -> Data {
        guard len >= 0 && len <= maxBytes else {
            throw Ap2pError.transport("read length out of bounds")
        }
        readLock.lock(); defer { readLock.unlock() }
        while buf.count < len {
            if try !fillOnce() {
                throw Ap2pError.transport("unexpected EOF")
            }
        }
        let out = Data(buf.prefix(len))
        buf.removeFirst(len)
        return out
    }

    func readUntil(_ needle: Data, maxBytes: Int) throws -> Data {
        readLock.lock(); defer { readLock.unlock() }
        while true {
            if let range = buf.range(of: needle) {
                let out = Data(buf[..<range.upperBound])
                buf.removeSubrange(..<range.upperBound)
                return out
            }
            if buf.count > maxBytes {
                throw Ap2pError.transport("header exceeded \(maxBytes) bytes")
            }
            if try !fillOnce() {
                throw Ap2pError.transport("unexpected EOF")
            }
        }
    }

    func readRest(maxBytes: Int = kMaxHttpBodyBytes) throws -> Data {
        readLock.lock(); defer { readLock.unlock() }
        while try fillOnce() {
            if buf.count > maxBytes {
                throw Ap2pError.transport("response body exceeded \(maxBytes) bytes")
            }
        }
        if buf.count > maxBytes {
            throw Ap2pError.transport("response body exceeded \(maxBytes) bytes")
        }
        let out = buf
        buf.removeAll()
        return out
    }
}

struct HttpResponse {
    let status: Int
    let headers: [String: String]
    let body: Data
}

private final class StreamingLimitDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    let maxBytes: Int
    let sem = DispatchSemaphore(value: 0)
    var httpResponse: HTTPURLResponse?
    var body = Data()
    var error: Error?
    private var finished = false

    init(maxBytes: Int) {
        self.maxBytes = maxBytes
    }

    private func complete(error err: Error? = nil) {
        guard !finished else { return }
        finished = true
        if let err { self.error = err }
        sem.signal()
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        if let http = response as? HTTPURLResponse {
            self.httpResponse = http
            if http.expectedContentLength > Int64(maxBytes) {
                complete(error: Ap2pError.transport("response body exceeded \(maxBytes) bytes"))
                completionHandler(.cancel)
                return
            }
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        if body.count + data.count > maxBytes {
            dataTask.cancel()
            complete(error: Ap2pError.transport("response body exceeded \(maxBytes) bytes"))
            return
        }
        body.append(data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        complete(error: error)
    }
}

func httpRequest(
    method: String,
    url: String,
    hostHeader: String? = nil,
    headers: [String: String] = [:],
    body: Data? = nil,
    proxy: ProxyConfig? = nil,
    allowCleartext: Bool = false,
    pinnedAnchorCerts: [SecCertificate]? = nil,
    maxBodyBytes: Int = kMaxHttpBodyBytes,
    timeoutSeconds: Int? = nil
) throws -> HttpResponse {
    let effTimeout = timeoutSeconds.map { max(1, $0) }
    let perOpTimeout = TimeInterval(effTimeout.map { min($0, 120) } ?? kIoTimeoutSeconds)
    let resourceTimeout = TimeInterval(effTimeout ?? (kIoTimeoutSeconds * 2))
    let waitSeconds = (effTimeout.map { $0 + 5 }) ?? (kIoTimeoutSeconds * 2 + 5)
    let u = try ParsedURL.parse(url)
    try checkTransportSecurity(u, allowCleartext: allowCleartext, hasProxy: proxy != nil)
    if let h = hostHeader { try validateHeader("Host", h) }
    for (k, v) in headers { try validateHeader(k, v) }

    if u.isTLS && proxy == nil && pinnedAnchorCerts == nil {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = perOpTimeout
        cfg.timeoutIntervalForResource = resourceTimeout
        cfg.httpAdditionalHeaders = ["User-Agent": "ap2p", "Accept-Language": "", "Accept-Encoding": "identity"]
        let delegate = StreamingLimitDelegate(maxBytes: maxBodyBytes)
        let session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }

        guard let nsUrl = URL(string: url) else { throw Ap2pError.invalidArgument("bad url") }
        var req = URLRequest(url: nsUrl, timeoutInterval: perOpTimeout)
        req.httpMethod = method
        req.httpBody = body
        if let h = hostHeader { req.setValue(h, forHTTPHeaderField: "Host") }
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        session.dataTask(with: req).resume()
        if delegate.sem.wait(timeout: .now() + .seconds(waitSeconds)) == .timedOut {
            throw Ap2pError.transport("HTTP request timed out")
        }
        if let e = delegate.error { throw e }
        guard let http = delegate.httpResponse else { throw Ap2pError.transport("empty response") }
        var hm: [String: String] = [:]
        for (k, v) in http.allHeaderFields {
            hm[String(describing: k).lowercased()] = String(describing: v)
        }
        return HttpResponse(status: http.statusCode, headers: hm, body: delegate.body)
    }

    let sock: ByteStream
    if u.isTLS {
        let sni = hostHeader.map { $0.split(separator: ":").first.map(String.init) ?? u.host } ?? u.host
        sock = try NwTlsStream.connect(
            targetHost: u.host,
            targetPort: u.port,
            sniHost: sni,
            proxy: proxy,
            timeoutSeconds: kIoTimeoutSeconds,
            pinnedAnchorCerts: pinnedAnchorCerts
        )
    } else {
        sock = try TcpStream.connectProxied(targetHost: u.host, targetPort: u.port, proxy: proxy)
    }
    defer { sock.close() }
    if let effTimeout {
        sock.setIoTimeout(seconds: effTimeout)
    }

    var req = "\(method) \(u.pathAndQuery) HTTP/1.1\r\n"
    req += "Host: \(hostHeader ?? u.hostWithPort)\r\n"
    req += "Connection: close\r\n"
    if !headers.keys.contains(where: { $0.lowercased() == "accept-encoding" }) {
        req += "Accept-Encoding: identity\r\n"
    }
    for (k, v) in headers {
        if k.lowercased() != "host" && k.lowercased() != "connection" {
            req += "\(k): \(v)\r\n"
        }
    }
    if let body {
        req += "Content-Length: \(body.count)\r\n"
    }
    req += "\r\n"
    try sock.writeAll(Data(req.utf8))
    if let body, !body.isEmpty { try sock.writeAll(body) }

    let head = try sock.readUntil(Data("\r\n\r\n".utf8), maxBytes: kMaxHeaderBytes)
    let lines = String(decoding: head, as: UTF8.self).components(separatedBy: "\r\n")
    guard let statusLine = lines.first else { throw Ap2pError.transport("missing status line") }
    let parts = statusLine.split(separator: " ")
    guard parts.count >= 2, let code = Int(parts[1]) else {
        throw Ap2pError.transport("malformed status line: \(statusLine)")
    }
    var hm: [String: String] = [:]
    for line in lines.dropFirst() where !line.isEmpty {
        if let idx = line.firstIndex(of: ":") {
            let k = line[..<idx].trimmingCharacters(in: .whitespaces).lowercased()
            let v = line[line.index(after: idx)...].trimmingCharacters(in: .whitespaces)
            hm[k] = v
        }
    }
    let bodyData: Data
    if let te = hm["transfer-encoding"], te.lowercased().contains("chunked") {
        bodyData = try readChunkedBody(sock: sock, maxBytes: maxBodyBytes)
    } else if let clStr = hm["content-length"] {
        let trimmed = clStr.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, trimmed.allSatisfy({ $0.isASCII && $0.isNumber }),
              let cl = Int(trimmed), cl >= 0, cl <= maxBodyBytes else {
            throw Ap2pError.transport("invalid or oversized Content-Length")
        }
        bodyData = try sock.readExact(cl, maxBytes: maxBodyBytes)
    } else {
        bodyData = try sock.readRest(maxBytes: maxBodyBytes)
    }
    return HttpResponse(status: code, headers: hm, body: bodyData)
}

func readChunkedBody(sock: ByteStream, maxBytes: Int = kMaxHttpBodyBytes) throws -> Data {
    var out = Data()
    while true {
        let sizeLine = try sock.readUntil(Data("\r\n".utf8), maxBytes: 128)
        let s = String(decoding: sizeLine, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        let hexPart = (s.split(separator: ";").first.map(String.init) ?? s).trimmingCharacters(in: .whitespaces)
        guard !hexPart.isEmpty, hexPart.count <= 16,
              hexPart.allSatisfy({ $0.isASCII && $0.isHexDigit }),
              let sz = UInt64(hexPart, radix: 16),
              sz <= UInt64(maxBytes) else {
            throw Ap2pError.transport("bad chunk size")
        }
        if sz == 0 {
            _ = try sock.readExact(2, maxBytes: maxBytes)
            return out
        }
        let nextSize = UInt64(out.count) + sz
        guard nextSize <= UInt64(maxBytes) else {
            throw Ap2pError.transport("chunked body exceeded \(maxBytes) bytes")
        }
        out.append(try sock.readExact(Int(sz), maxBytes: maxBytes))
        let crlf = try sock.readExact(2, maxBytes: maxBytes)
        guard crlf == Data([0x0d, 0x0a]) else {
            throw Ap2pError.transport("malformed chunk terminator")
        }
    }
}

private let kWsAcceptGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

/// Pure RFC 6455 WebSocket client with TLS (`Network.framework`), accept-key validation, and strict frame rules.
final class WsClient: @unchecked Sendable {
    private let sock: ByteStream
    private let closedLock = NSLock()
    private var closed = false

    private init(sock: ByteStream) { self.sock = sock }

    static func connect(
        url: String,
        hostHeader: String? = nil,
        originHeader: String? = nil,
        proxy: ProxyConfig? = nil,
        allowCleartext: Bool = false,
        pinnedAnchorCerts: [SecCertificate]? = nil
    ) throws -> WsClient {
        let u = try ParsedURL.parse(url)
        try checkTransportSecurity(u, allowCleartext: allowCleartext, hasProxy: proxy != nil)
        if let h = hostHeader { try validateHeader("Host", h) }
        if let o = originHeader { try validateHeader("Origin", o) }

        let sock: ByteStream
        if u.isTLS {
            let sni = hostHeader.map { $0.split(separator: ":").first.map(String.init) ?? u.host } ?? u.host
            sock = try NwTlsStream.connect(
                targetHost: u.host,
                targetPort: u.port,
                sniHost: sni,
                proxy: proxy,
                pinnedAnchorCerts: pinnedAnchorCerts
            )
        } else {
            sock = try TcpStream.connectProxied(targetHost: u.host, targetPort: u.port, proxy: proxy)
        }
        do {
            var keyBytes = [UInt8](repeating: 0, count: 16)
            guard SecRandomCopyBytes(kSecRandomDefault, 16, &keyBytes) == errSecSuccess else {
                throw Ap2pError.transport("CSPRNG failed")
            }
            let key = Data(keyBytes).base64EncodedString()
            let expectedAccept = Data(Insecure.SHA1.hash(data: Data((key + kWsAcceptGuid).utf8))).base64EncodedString()

            var req = "GET \(u.pathAndQuery) HTTP/1.1\r\n"
            req += "Host: \(hostHeader ?? u.hostWithPort)\r\n"
            req += "Upgrade: websocket\r\n"
            req += "Connection: Upgrade\r\n"
            req += "Sec-WebSocket-Key: \(key)\r\n"
            req += "Sec-WebSocket-Version: 13\r\n"
            if let originHeader { req += "Origin: \(originHeader)\r\n" }
            req += "\r\n"
            try sock.writeAll(Data(req.utf8))
            let head = try sock.readUntil(Data("\r\n\r\n".utf8), maxBytes: 16_384)
            let lines = String(decoding: head, as: UTF8.self).components(separatedBy: "\r\n")
            let statusLine = lines.first ?? ""
            guard statusLine.contains(" 101 ") else {
                throw Ap2pError.transport("WebSocket upgrade rejected: \(statusLine)")
            }
            var acceptVal: String?
            for line in lines.dropFirst() where !line.isEmpty {
                if let idx = line.firstIndex(of: ":") {
                    let k = line[..<idx].trimmingCharacters(in: .whitespaces).lowercased()
                    if k == "sec-websocket-accept" {
                        acceptVal = line[line.index(after: idx)...].trimmingCharacters(in: .whitespaces)
                    }
                }
            }
            guard acceptVal == expectedAccept else {
                throw Ap2pError.transport("invalid Sec-WebSocket-Accept")
            }
            sock.clearReadTimeout()
            return WsClient(sock: sock)
        } catch {
            sock.close()
            throw error
        }
    }

    private func isClosed() -> Bool {
        closedLock.lock(); defer { closedLock.unlock() }
        return closed
    }

    func sendText(_ text: String) throws {
        try sendFrame(opcode: 0x01, payload: Data(text.utf8))
    }

    func sendPong(_ payload: Data) throws {
        guard payload.count <= 125 else {
            throw Ap2pError.transport("pong payload too large")
        }
        try sendFrame(opcode: 0x0A, payload: payload)
    }

    func sendClose() {
        closedLock.lock()
        let already = closed
        closed = true
        closedLock.unlock()
        if !already {
            try? writeFrameUnchecked(opcode: 0x08, payload: Data())
            sock.close()
        }
    }

    private func sendFrame(opcode: UInt8, payload: Data) throws {
        guard !isClosed() else { throw Ap2pError.transport("WebSocket closed") }
        try writeFrameUnchecked(opcode: opcode, payload: payload)
    }

    private func writeFrameUnchecked(opcode: UInt8, payload: Data) throws {
        var frame = Data([0x80 | opcode])
        let len = payload.count
        if len < 126 {
            frame.append(0x80 | UInt8(len))
        } else if len <= 0xffff {
            frame.append(0x80 | 126)
            frame.append(UInt8((len >> 8) & 0xff))
            frame.append(UInt8(len & 0xff))
        } else {
            frame.append(0x80 | 127)
            let v = UInt64(len)
            for shift in stride(from: 56, through: 0, by: -8) {
                frame.append(UInt8((v >> shift) & 0xff))
            }
        }
        var mask = [UInt8](repeating: 0, count: 4)
        guard SecRandomCopyBytes(kSecRandomDefault, 4, &mask) == errSecSuccess else {
            throw Ap2pError.transport("CSPRNG failed")
        }
        frame.append(contentsOf: mask)
        var masked = Data(count: len)
        payload.withUnsafeBytes { src in
            masked.withUnsafeMutableBytes { dst in
                let s = src.bindMemory(to: UInt8.self)
                let d = dst.bindMemory(to: UInt8.self)
                for i in 0..<len { d[i] = s[i] ^ mask[i & 3] }
            }
        }
        frame.append(masked)
        try sock.writeAll(frame)
    }

    func readTextMessage() throws -> String? {
        var assembled = Data()
        var assembling = false
        while !isClosed() {
            let hdr = try sock.readExact(2)
            let fin = (hdr[0] & 0x80) != 0
            let rsv = hdr[0] & 0x70
            let opcode = hdr[0] & 0x0f
            let masked = (hdr[1] & 0x80) != 0
            guard rsv == 0 else {
                throw Ap2pError.transport("non-zero WebSocket RSV bits")
            }
            guard !masked else {
                throw Ap2pError.transport("masked server WebSocket frame rejected")
            }
            var len = UInt64(hdr[1] & 0x7f)
            if len == 126 {
                let ext = try sock.readExact(2)
                len = (UInt64(ext[0]) << 8) | UInt64(ext[1])
            } else if len == 127 {
                let ext = try sock.readExact(8)
                guard (ext[0] & 0x80) == 0 else {
                    throw Ap2pError.transport("invalid 64-bit WebSocket frame length")
                }
                len = 0
                for b in ext { len = (len << 8) | UInt64(b) }
            }
            if opcode >= 0x08 {
                guard fin && len <= 125 else {
                    throw Ap2pError.transport("invalid WebSocket control frame")
                }
            }
            guard len <= UInt64(kMaxWsMessageBytes) else {
                throw Ap2pError.transport("WebSocket frame too large")
            }
            let payload = len > 0 ? try sock.readExact(Int(len)) : Data()
            switch opcode {
            case 0x08:
                return nil
            case 0x09:
                try? sendPong(payload)
            case 0x0A:
                continue
            case 0x01:
                guard !assembling else {
                    throw Ap2pError.transport("unexpected text frame during fragmentation")
                }
                if fin {
                    return String(decoding: payload, as: UTF8.self)
                }
                assembling = true
                assembled = payload
            case 0x00:
                guard assembling else {
                    throw Ap2pError.transport("unexpected continuation frame")
                }
                guard assembled.count + payload.count <= kMaxWsMessageBytes else {
                    throw Ap2pError.transport("WebSocket message exceeded \(kMaxWsMessageBytes) bytes")
                }
                assembled.append(payload)
                if fin {
                    return String(decoding: assembled, as: UTF8.self)
                }
            default:
                throw Ap2pError.transport("unsupported WebSocket opcode \(opcode)")
            }
        }
        return nil
    }
}
