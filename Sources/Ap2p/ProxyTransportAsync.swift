import Foundation
import CryptoKit
import Network
import Security
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

private let kAsyncQueue = DispatchQueue(label: "ap2p.async.io", qos: .userInitiated, attributes: .concurrent)
private let kConnectTimeoutSeconds = 10

private final class CancelBox: @unchecked Sendable {
    private let lock = NSLock()
    private var action: (@Sendable () -> Void)?
    private var cancelled = false

    func set(_ fn: @escaping @Sendable () -> Void) {
        let runNow: Bool
        lock.lock()
        if cancelled {
            runNow = true
        } else {
            action = fn
            runNow = false
        }
        lock.unlock()
        if runNow { fn() }
    }

    func cancel() {
        let fn: (@Sendable () -> Void)?
        lock.lock()
        cancelled = true
        fn = action
        action = nil
        lock.unlock()
        fn?()
    }
}

private final class OnceResume<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var cont: CheckedContinuation<T, Error>?
    private var timer: DispatchWorkItem?

    init(_ cont: CheckedContinuation<T, Error>) {
        self.cont = cont
    }

    func setTimer(_ item: DispatchWorkItem) {
        lock.lock()
        if cont != nil {
            timer = item
            lock.unlock()
        } else {
            lock.unlock()
            item.cancel()
        }
    }

    func resume(returning value: T) {
        lock.lock()
        guard let c = cont else {
            lock.unlock()
            return
        }
        cont = nil
        let t = timer
        timer = nil
        lock.unlock()
        t?.cancel()
        c.resume(returning: value)
    }

    func resume(throwing error: Error) {
        lock.lock()
        guard let c = cont else {
            lock.unlock()
            return
        }
        cont = nil
        let t = timer
        timer = nil
        lock.unlock()
        t?.cancel()
        c.resume(throwing: error)
    }
}

private final class AsyncUrlSessionDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    let maxBytes: Int
    private let lock = NSLock()
    private var resumeBox: OnceResume<HttpResponse>?
    private var httpResponse: HTTPURLResponse?
    private var body = Data()

    init(maxBytes: Int, resumeBox: OnceResume<HttpResponse>) {
        self.maxBytes = maxBytes
        self.resumeBox = resumeBox
    }

    func finishError(_ error: Error) {
        lock.lock()
        let box = resumeBox
        resumeBox = nil
        lock.unlock()
        box?.resume(throwing: error)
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
        guard let http = response as? HTTPURLResponse else {
            completionHandler(.allow)
            return
        }
        if http.expectedContentLength > Int64(maxBytes) {
            dataTask.cancel()
            finishError(Ap2pError.transport("response body exceeded \(maxBytes) bytes"))
            completionHandler(.cancel)
            return
        }
        lock.lock()
        httpResponse = http
        lock.unlock()
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        if body.count + data.count > maxBytes {
            let box = resumeBox
            resumeBox = nil
            lock.unlock()
            dataTask.cancel()
            box?.resume(throwing: Ap2pError.transport("response body exceeded \(maxBytes) bytes"))
            return
        }
        body.append(data)
        lock.unlock()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        let box = resumeBox
        resumeBox = nil
        let http = httpResponse
        let data = body
        lock.unlock()
        guard let box else { return }
        if let error {
            box.resume(throwing: error)
            return
        }
        guard let http else {
            box.resume(throwing: Ap2pError.transport("empty response"))
            return
        }
        var hm: [String: String] = [:]
        for (k, v) in http.allHeaderFields {
            hm[String(describing: k).lowercased()] = String(describing: v)
        }
        box.resume(returning: HttpResponse(status: http.statusCode, headers: hm, body: data))
    }
}

private func validateAsyncHeader(_ name: String, _ value: String) throws {
    if containsControlChars(name) || containsControlChars(value) || name.isEmpty || name.contains(":") {
        throw Ap2pError.invalidArgument("invalid HTTP header")
    }
}

protocol AsyncByteStream: AnyObject, Sendable {
    func writeAll(_ data: Data) async throws
    func readExact(_ len: Int, maxBytes: Int) async throws -> Data
    func readUntil(_ needle: Data, maxBytes: Int) async throws -> Data
    func readRest(maxBytes: Int) async throws -> Data
    func clearReadTimeout()
    func setIoTimeout(seconds: Int)
    func close()
}

extension AsyncByteStream {
    func readExact(_ len: Int) async throws -> Data {
        try await readExact(len, maxBytes: kMaxHttpBodyBytes)
    }
}

/// Non-blocking POSIX TCP stream driven by DispatchSourceRead/Write (zero parked threads).
final class AsyncTcpStream: AsyncByteStream, @unchecked Sendable {
    private let q: DispatchQueue
    private let stateLock = NSLock()
    private var fd: Int32
    private var closed = false
    private var buf = Data()
    private var readTimeoutSeconds: Int?
    private var writeTimeoutSeconds: Int
    private var ioDeadline: Date?
    private var activeReadSource: DispatchSourceRead?
    private var activeWriteSource: DispatchSourceWrite?
    private var activeSourceCount = 0
    private var pendingCloseFd: Int32 = -1

    init(fd: Int32, timeoutSeconds: Int = kIoTimeoutSeconds) throws {
        self.fd = fd
        self.q = DispatchQueue(label: "ap2p.tcp.\(UUID().uuidString)")
        self.readTimeoutSeconds = timeoutSeconds
        self.writeTimeoutSeconds = timeoutSeconds
        let flags = fcntl(fd, F_GETFL, 0)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
            let e = errno
            self.fd = -1
            Darwin.close(fd)
            throw Ap2pError.transport("fcntl O_NONBLOCK failed (errno \(e))")
        }
        #if canImport(Darwin)
        var yes: Int32 = 1
        guard Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            let e = errno
            self.fd = -1
            Darwin.close(fd)
            throw Ap2pError.transport("setsockopt SO_NOSIGPIPE failed (errno \(e))")
        }
        #endif
    }

    deinit { close() }

    func clearReadTimeout() {
        stateLock.lock()
        readTimeoutSeconds = nil
        ioDeadline = nil
        stateLock.unlock()
    }

    func setIoTimeout(seconds: Int) {
        let clamped = max(1, seconds)
        stateLock.lock()
        writeTimeoutSeconds = clamped
        readTimeoutSeconds = min(max(clamped, 1), 120)
        ioDeadline = Date().addingTimeInterval(TimeInterval(clamped))
        stateLock.unlock()
    }

    private func remainingTimeout(baseSeconds: Int?) -> TimeInterval? {
        stateLock.lock()
        let dl = ioDeadline
        stateLock.unlock()
        guard let base = baseSeconds else { return nil }
        var waitSec = TimeInterval(base)
        if let dl {
            waitSec = min(waitSec, dl.timeIntervalSinceNow)
        }
        return waitSec
    }

    func close() {
        var fdToClose: Int32 = -1
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        closed = true
        let rs = activeReadSource
        let ws = activeWriteSource
        activeReadSource = nil
        activeWriteSource = nil
        let f = fd
        fd = -1
        if f >= 0 {
            Darwin.shutdown(f, SHUT_RDWR)
            if activeSourceCount == 0 {
                fdToClose = f
            } else {
                pendingCloseFd = f
            }
        }
        stateLock.unlock()
        rs?.cancel()
        ws?.cancel()
        if fdToClose >= 0 {
            Darwin.close(fdToClose)
        }
    }

    private func finishSource() {
        var fdToClose: Int32 = -1
        stateLock.lock()
        activeSourceCount = max(0, activeSourceCount - 1)
        if activeSourceCount == 0 && pendingCloseFd >= 0 {
            fdToClose = pendingCloseFd
            pendingCloseFd = -1
        }
        stateLock.unlock()
        if fdToClose >= 0 {
            Darwin.close(fdToClose)
        }
    }

    private func currentFd() -> Int32 {
        stateLock.lock(); defer { stateLock.unlock() }
        return closed ? -1 : fd
    }

    static func connectDirect(host: String, port: UInt16, timeoutSeconds: Int = kConnectTimeoutSeconds) async throws -> AsyncTcpStream {
        let resolved: [(family: Int32, socktype: Int32, proto: Int32, addr: Data)] = try await withCheckedThrowingContinuation { cont in
            kAsyncQueue.async {
                var hints = addrinfo()
                hints.ai_family = AF_UNSPEC
                hints.ai_socktype = SOCK_STREAM
                var res: UnsafeMutablePointer<addrinfo>?
                let rc = getaddrinfo(host, String(port), &hints, &res)
                guard rc == 0, let first = res else {
                    cont.resume(throwing: Ap2pError.transport("DNS resolution failed for \(host)"))
                    return
                }
                defer { freeaddrinfo(res) }
                var list: [(Int32, Int32, Int32, Data)] = []
                var cur: UnsafeMutablePointer<addrinfo>? = first
                while let ai = cur {
                    let data = Data(bytes: ai.pointee.ai_addr, count: Int(ai.pointee.ai_addrlen))
                    list.append((ai.pointee.ai_family, ai.pointee.ai_socktype, ai.pointee.ai_protocol, data))
                    cur = ai.pointee.ai_next
                }
                cont.resume(returning: list)
            }
        }
        var lastErr: Int32 = 0
        for item in resolved {
            let s = socket(item.family, item.socktype, item.proto)
            guard s >= 0 else { continue }
            #if canImport(Darwin)
            var yes: Int32 = 1
            if Darwin.setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size)) != 0 {
                lastErr = errno
                Darwin.close(s)
                continue
            }
            #endif
            let flags = fcntl(s, F_GETFL, 0)
            _ = fcntl(s, F_SETFL, flags | O_NONBLOCK)
            let cr: Int32 = item.addr.withUnsafeBytes { raw in
                connect(s, raw.bindMemory(to: sockaddr.self).baseAddress, socklen_t(raw.count))
            }
            if cr == 0 {
                return try AsyncTcpStream(fd: s, timeoutSeconds: kIoTimeoutSeconds)
            }
            if errno != EINPROGRESS {
                lastErr = errno
                Darwin.close(s)
                continue
            }
            var connected = false
            do {
                try await waitWritable(fd: s, timeoutSeconds: timeoutSeconds)
                var soErr: Int32 = 0
                var len = socklen_t(MemoryLayout<Int32>.size)
                if getsockopt(s, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0 && soErr == 0 {
                    connected = true
                } else {
                    lastErr = soErr
                    Darwin.close(s)
                }
            } catch {
                Darwin.close(s)
                if Task.isCancelled {
                    throw Ap2pError.transport("connect cancelled")
                }
                lastErr = ETIMEDOUT
            }
            if connected {
                return try AsyncTcpStream(fd: s, timeoutSeconds: kIoTimeoutSeconds)
            }
        }
        throw Ap2pError.transport("connect failed to \(host):\(port) (errno \(lastErr))")
    }

    private static func waitWritable(fd: Int32, timeoutSeconds: Int) async throws {
        let cancelBox = CancelBox()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                let box = OnceResume(cont)
                let q = DispatchQueue(label: "ap2p.tcp.conn.\(UUID().uuidString)")
                let src = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: q)
                src.setEventHandler {
                    src.cancel()
                    box.resume(returning: ())
                }
                src.setCancelHandler {
                    box.resume(throwing: Ap2pError.transport("connect cancelled"))
                }
                cancelBox.set {
                    src.cancel()
                    box.resume(throwing: Ap2pError.transport("connect cancelled"))
                }
                let timer = DispatchWorkItem {
                    src.cancel()
                    box.resume(throwing: Ap2pError.transport("connect timed out"))
                }
                box.setTimer(timer)
                q.asyncAfter(deadline: .now() + .seconds(timeoutSeconds), execute: timer)
                src.resume()
            }
        } onCancel: {
            cancelBox.cancel()
        }
    }

    static func connectProxied(targetHost: String, targetPort: UInt16, proxy: ProxyConfig?) async throws -> AsyncTcpStream {
        guard let proxy else {
            return try await connectDirect(host: targetHost, port: targetPort)
        }
        let pu = try ParsedURL.parseProxy(proxy.url)
        let sock = try await connectDirect(host: pu.host, port: pu.port)
        do {
            if pu.scheme == "socks5" || pu.scheme == "socks5h" {
                try await socks5Handshake(sock: sock, host: targetHost, port: targetPort, user: pu.user, password: pu.password)
            } else if pu.scheme == "http" {
                try await httpConnectHandshake(sock: sock, host: targetHost, port: targetPort, user: pu.user, password: pu.password)
            } else {
                throw Ap2pError.invalidArgument("unsupported proxy scheme: \(pu.scheme)")
            }
            return sock
        } catch {
            sock.close()
            throw error
        }
    }

    private static func socks5Handshake(sock: AsyncTcpStream, host: String, port: UInt16, user: String?, password: String?) async throws {
        let hasAuth = (user != nil || password != nil)
        try await sock.writeAll(hasAuth ? Data([0x05, 0x02, 0x00, 0x02]) : Data([0x05, 0x01, 0x00]))
        let greet = try await sock.readExact(2)
        guard greet[0] == 0x05 else { throw Ap2pError.transport("SOCKS5 bad version") }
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
            try await sock.writeAll(auth)
            let aresp = try await sock.readExact(2)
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
            guard hb.count <= 255 else { throw Ap2pError.invalidArgument("SOCKS5 hostname too long") }
            req.append(0x03)
            req.append(UInt8(hb.count))
            req.append(hb)
        }
        req.append(UInt8((port >> 8) & 0xff))
        req.append(UInt8(port & 0xff))
        try await sock.writeAll(req)
        let hdr = try await sock.readExact(4)
        guard hdr[0] == 0x05 && hdr[1] == 0x00 else {
            throw Ap2pError.transport("SOCKS5 connect failed (code \(hdr[1]))")
        }
        switch hdr[3] {
        case 0x01: _ = try await sock.readExact(6)
        case 0x04: _ = try await sock.readExact(18)
        case 0x03:
            let l = try await sock.readExact(1)
            _ = try await sock.readExact(Int(l[0]) + 2)
        default:
            throw Ap2pError.transport("SOCKS5 unknown ATYP \(hdr[3])")
        }
    }

    private static func httpConnectHandshake(sock: AsyncTcpStream, host: String, port: UInt16, user: String?, password: String?) async throws {
        let formatted = host.contains(":") ? "[\(host)]" : host
        var req = "CONNECT \(formatted):\(port) HTTP/1.1\r\nHost: \(formatted):\(port)\r\n"
        if user != nil || password != nil {
            let creds = Data("\(user ?? ""):\(password ?? "")".utf8).base64EncodedString()
            req += "Proxy-Authorization: Basic \(creds)\r\n"
        }
        req += "\r\n"
        try await sock.writeAll(Data(req.utf8))
        let head = try await sock.readUntil(Data("\r\n\r\n".utf8), maxBytes: 16_384)
        let line = String(decoding: head, as: UTF8.self).components(separatedBy: "\r\n").first ?? ""
        let parts = line.split(separator: " ")
        guard parts.count >= 2, let code = Int(parts[1]), (200..<300).contains(code) else {
            throw Ap2pError.transport("HTTP CONNECT rejected: \(line)")
        }
    }

    func writeAll(_ data: Data) async throws {
        var sent = 0
        while sent < data.count {
            let (f, n, err): (Int32, Int, Int32) = stateLock.withLock {
                if closed || fd < 0 { return (-1, -1, EPIPE) }
                let rc = data.withUnsafeBytes { raw in
                    Darwin.send(fd, raw.baseAddress!.advanced(by: sent), raw.count - sent, 0)
                }
                return (fd, rc, rc < 0 ? errno : 0)
            }
            guard f >= 0 else { throw Ap2pError.transport("socket closed") }
            if n > 0 {
                sent += n
                continue
            }
            if n < 0 && err == EINTR { continue }
            if n < 0 && (err == EAGAIN || err == EWOULDBLOCK) {
                let waitSec = remainingTimeout(baseSeconds: writeTimeoutSeconds)
                if let w = waitSec, w <= 0 { throw Ap2pError.transport("socket write timed out") }
                try await awaitSourceWrite(fd: f, timeoutSeconds: waitSec)
                continue
            }
            throw Ap2pError.transport("socket write failed (errno \(err))")
        }
    }

    private func awaitSourceWrite(fd: Int32, timeoutSeconds: TimeInterval?) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let box = OnceResume(cont)
            let src = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: q)
            src.setEventHandler { [weak self] in
                self?.stateLock.lock()
                if self?.activeWriteSource === src { self?.activeWriteSource = nil }
                self?.stateLock.unlock()
                src.cancel()
                box.resume(returning: ())
            }
            src.setCancelHandler {
                self.stateLock.lock()
                if self.activeWriteSource === src { self.activeWriteSource = nil }
                self.stateLock.unlock()
                self.finishSource()
                box.resume(throwing: Ap2pError.transport("socket closed"))
            }
            stateLock.lock()
            if closed || self.fd != fd {
                stateLock.unlock()
                src.setCancelHandler {}
                src.cancel()
                src.resume()
                box.resume(throwing: Ap2pError.transport("socket closed"))
                return
            }
            activeSourceCount += 1
            activeWriteSource = src
            stateLock.unlock()
            if let t = timeoutSeconds {
                let timer = DispatchWorkItem { [weak self] in
                    self?.stateLock.lock()
                    if self?.activeWriteSource === src { self?.activeWriteSource = nil }
                    self?.stateLock.unlock()
                    src.cancel()
                    box.resume(throwing: Ap2pError.transport("socket write timed out"))
                }
                box.setTimer(timer)
                q.asyncAfter(deadline: .now() + t, execute: timer)
            }
            src.resume()
        }
    }

    private func awaitSourceRead(fd: Int32, timeoutSeconds: TimeInterval?) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let box = OnceResume(cont)
            let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: q)
            src.setEventHandler { [weak self] in
                self?.stateLock.lock()
                if self?.activeReadSource === src { self?.activeReadSource = nil }
                self?.stateLock.unlock()
                src.cancel()
                box.resume(returning: ())
            }
            src.setCancelHandler {
                self.stateLock.lock()
                if self.activeReadSource === src { self.activeReadSource = nil }
                self.stateLock.unlock()
                self.finishSource()
                box.resume(throwing: Ap2pError.transport("socket closed"))
            }
            stateLock.lock()
            if closed || self.fd != fd {
                stateLock.unlock()
                src.setCancelHandler {}
                src.cancel()
                src.resume()
                box.resume(throwing: Ap2pError.transport("socket closed"))
                return
            }
            activeSourceCount += 1
            activeReadSource = src
            stateLock.unlock()
            if let t = timeoutSeconds {
                let timer = DispatchWorkItem { [weak self] in
                    self?.stateLock.lock()
                    if self?.activeReadSource === src { self?.activeReadSource = nil }
                    self?.stateLock.unlock()
                    src.cancel()
                    box.resume(throwing: Ap2pError.transport("socket read timed out"))
                }
                box.setTimer(timer)
                q.asyncAfter(deadline: .now() + t, execute: timer)
            }
            src.resume()
        }
    }

    private func fillOnce() async throws -> Bool {
        while true {
            var tmp = [UInt8](repeating: 0, count: 16_384)
            let (f, n, err): (Int32, Int, Int32) = stateLock.withLock {
                if closed || fd < 0 { return (-1, 0, 0) }
                let rc = Darwin.recv(fd, &tmp, tmp.count, 0)
                return (fd, rc, rc < 0 ? errno : 0)
            }
            guard f >= 0 else { return false }
            if n == 0 { return false }
            if n > 0 {
                buf.append(contentsOf: tmp[0..<n])
                return true
            }
            if err == EINTR { continue }
            if err == EAGAIN || err == EWOULDBLOCK {
                let waitSec = remainingTimeout(baseSeconds: readTimeoutSeconds)
                if let w = waitSec, w <= 0 { throw Ap2pError.transport("socket read timed out") }
                try await awaitSourceRead(fd: f, timeoutSeconds: waitSec)
                continue
            }
            throw Ap2pError.transport("socket read failed (errno \(err))")
        }
    }

    func readExact(_ len: Int, maxBytes: Int = kMaxHttpBodyBytes) async throws -> Data {
        guard len >= 0 && len <= maxBytes else {
            throw Ap2pError.transport("read length out of bounds")
        }
        while buf.count < len {
            if try await !fillOnce() { throw Ap2pError.transport("unexpected EOF") }
        }
        let out = Data(buf.prefix(len))
        buf.removeFirst(len)
        return out
    }

    func readUntil(_ needle: Data, maxBytes: Int) async throws -> Data {
        while true {
            if let range = buf.range(of: needle) {
                let out = Data(buf[..<range.upperBound])
                buf.removeSubrange(..<range.upperBound)
                return out
            }
            if buf.count > maxBytes { throw Ap2pError.transport("header exceeded \(maxBytes) bytes") }
            if try await !fillOnce() { throw Ap2pError.transport("unexpected EOF") }
        }
    }

    func readRest(maxBytes: Int = kMaxHttpBodyBytes) async throws -> Data {
        while try await fillOnce() {
            if buf.count > maxBytes { throw Ap2pError.transport("response body exceeded \(maxBytes) bytes") }
        }
        if buf.count > maxBytes { throw Ap2pError.transport("response body exceeded \(maxBytes) bytes") }
        let out = buf
        buf.removeAll()
        return out
    }
}

/// Non-blocking `Network.framework` TLS stream (zero parked threads).
@available(macOS 14.0, iOS 17.0, *)
final class AsyncNwTlsStream: AsyncByteStream, @unchecked Sendable {
    private let connection: NWConnection
    private let q: DispatchQueue
    private let stateLock = NSLock()
    private var closed = false
    private var buf = Data()
    private var readTimeoutSeconds: Int?
    private var writeTimeoutSeconds: Int
    private var ioDeadline: Date?

    private init(connection: NWConnection, queue: DispatchQueue, timeoutSeconds: Int) {
        self.connection = connection
        self.q = queue
        self.readTimeoutSeconds = timeoutSeconds
        self.writeTimeoutSeconds = timeoutSeconds
    }

    deinit { close() }

    func clearReadTimeout() {
        stateLock.lock()
        readTimeoutSeconds = nil
        ioDeadline = nil
        stateLock.unlock()
    }

    func setIoTimeout(seconds: Int) {
        let clamped = max(1, seconds)
        stateLock.lock()
        writeTimeoutSeconds = clamped
        readTimeoutSeconds = min(max(clamped, 1), 120)
        ioDeadline = Date().addingTimeInterval(TimeInterval(clamped))
        stateLock.unlock()
    }

    func close() {
        stateLock.lock()
        if closed { stateLock.unlock(); return }
        closed = true
        stateLock.unlock()
        connection.cancel()
    }

    private func ensureOpen() throws {
        stateLock.lock(); defer { stateLock.unlock() }
        if closed { throw Ap2pError.transport("TLS stream closed") }
    }

    static func connect(
        targetHost: String,
        targetPort: UInt16,
        sniHost: String? = nil,
        proxy: ProxyConfig? = nil,
        timeoutSeconds: Int = kConnectTimeoutSeconds,
        pinnedAnchorCerts: [SecCertificate]? = nil
    ) async throws -> AsyncNwTlsStream {
        guard let port = NWEndpoint.Port(rawValue: targetPort) else {
            throw Ap2pError.invalidArgument("invalid port")
        }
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
            let verifyQ = DispatchQueue(label: "ap2p.tls.verify")
            sec_protocol_options_set_verify_block(secOpts, { _, trust, complete in
                let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
                SecTrustSetAnchorCertificates(secTrust, anchors as CFArray)
                SecTrustSetAnchorCertificatesOnly(secTrust, true)
                var cfErr: CFError?
                complete(SecTrustEvaluateWithError(secTrust, &cfErr))
            }, verifyQ)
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
            pc.allowFailover = false
            let privacyCtx = NWParameters.PrivacyContext(description: "ap2p.proxy")
            privacyCtx.proxyConfigurations = [pc]
            params.setPrivacyContext(privacyCtx)
        }
        let conn = NWConnection(host: NWEndpoint.Host(targetHost), port: port, using: params)
        let q = DispatchQueue(label: "ap2p.nw.\(UUID().uuidString)")
        let cancelBox = CancelBox()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                let box = OnceResume(cont)
                cancelBox.set {
                    conn.cancel()
                    box.resume(throwing: Ap2pError.transport("TLS connect cancelled"))
                }
                conn.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        box.resume(returning: ())
                    case .waiting(let err):
                        conn.cancel()
                        box.resume(throwing: Ap2pError.transport("TLS/proxy connect failed: \(err)"))
                    case .failed(let err):
                        box.resume(throwing: Ap2pError.transport("TLS connect failed: \(err)"))
                    case .cancelled:
                        box.resume(throwing: Ap2pError.transport("TLS connect cancelled"))
                    default:
                        break
                    }
                }
                let timer = DispatchWorkItem {
                    conn.cancel()
                    box.resume(throwing: Ap2pError.transport("TLS connect timed out"))
                }
                box.setTimer(timer)
                q.asyncAfter(deadline: .now() + .seconds(timeoutSeconds), execute: timer)
                conn.start(queue: q)
            }
        } onCancel: {
            cancelBox.cancel()
        }
        return AsyncNwTlsStream(connection: conn, queue: q, timeoutSeconds: kIoTimeoutSeconds)
    }

    func writeAll(_ data: Data) async throws {
        try ensureOpen()
        let waitSec: TimeInterval = stateLock.withLock {
            var w = TimeInterval(writeTimeoutSeconds)
            if let d = ioDeadline { w = min(w, d.timeIntervalSinceNow) }
            return w
        }
        guard waitSec > 0 else {
            close()
            throw Ap2pError.transport("TLS write timed out")
        }
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let box = OnceResume(cont)
            let timer = DispatchWorkItem { [weak self] in
                self?.close()
                box.resume(throwing: Ap2pError.transport("TLS write timed out"))
            }
            box.setTimer(timer)
            q.asyncAfter(deadline: .now() + waitSec, execute: timer)
            connection.send(content: data, completion: .contentProcessed { err in
                if let err {
                    box.resume(throwing: Ap2pError.transport("TLS write failed: \(err)"))
                } else {
                    box.resume(returning: ())
                }
            })
        }
    }

    private func fillOnce() async throws -> Bool {
        try ensureOpen()
        let (curTimeout, curDeadline): (Int?, Date?) = stateLock.withLock {
            (readTimeoutSeconds, ioDeadline)
        }
        var waitSec: TimeInterval? = nil
        if let curTimeout {
            var w = TimeInterval(curTimeout)
            if let curDeadline { w = min(w, curDeadline.timeIntervalSinceNow) }
            guard w > 0 else {
                close()
                throw Ap2pError.transport("TLS read timed out")
            }
            waitSec = w
        }
        let chunk: Data? = try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data?, Error>) in
            let box = OnceResume(cont)
            if let w = waitSec {
                let timer = DispatchWorkItem { [weak self] in
                    self?.close()
                    box.resume(throwing: Ap2pError.transport("TLS read timed out"))
                }
                box.setTimer(timer)
                q.asyncAfter(deadline: .now() + w, execute: timer)
            }
            connection.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { data, _, isComplete, err in
                if let data, !data.isEmpty {
                    box.resume(returning: data)
                } else if isComplete {
                    box.resume(returning: nil)
                } else if let err {
                    box.resume(throwing: Ap2pError.transport("TLS read failed: \(err)"))
                } else {
                    box.resume(returning: nil)
                }
            }
        }
        if let chunk {
            buf.append(chunk)
            return true
        }
        return false
    }

    func readExact(_ len: Int, maxBytes: Int = kMaxHttpBodyBytes) async throws -> Data {
        guard len >= 0 && len <= maxBytes else {
            throw Ap2pError.transport("read length out of bounds")
        }
        while buf.count < len {
            if try await !fillOnce() { throw Ap2pError.transport("unexpected EOF") }
        }
        let out = Data(buf.prefix(len))
        buf.removeFirst(len)
        return out
    }

    func readUntil(_ needle: Data, maxBytes: Int) async throws -> Data {
        while true {
            if let range = buf.range(of: needle) {
                let out = Data(buf[..<range.upperBound])
                buf.removeSubrange(..<range.upperBound)
                return out
            }
            if buf.count > maxBytes { throw Ap2pError.transport("header exceeded \(maxBytes) bytes") }
            if try await !fillOnce() { throw Ap2pError.transport("unexpected EOF") }
        }
    }

    func readRest(maxBytes: Int = kMaxHttpBodyBytes) async throws -> Data {
        while try await fillOnce() {
            if buf.count > maxBytes { throw Ap2pError.transport("response body exceeded \(maxBytes) bytes") }
        }
        if buf.count > maxBytes { throw Ap2pError.transport("response body exceeded \(maxBytes) bytes") }
        let out = buf
        buf.removeAll()
        return out
    }
}

private func readChunkedBodyAsync(sock: AsyncByteStream, maxBytes: Int = kMaxHttpBodyBytes) async throws -> Data {
    var out = Data()
    while true {
        let sizeLine = try await sock.readUntil(Data("\r\n".utf8), maxBytes: 128)
        let s = String(decoding: sizeLine, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        let hexPart = (s.split(separator: ";").first.map(String.init) ?? s).trimmingCharacters(in: .whitespaces)
        guard !hexPart.isEmpty, hexPart.count <= 16,
              hexPart.allSatisfy({ $0.isASCII && $0.isHexDigit }),
              let sz = UInt64(hexPart, radix: 16),
              sz <= UInt64(maxBytes) else {
            throw Ap2pError.transport("bad chunk size")
        }
        if sz == 0 {
            _ = try await sock.readExact(2, maxBytes: maxBytes)
            return out
        }
        guard UInt64(out.count) + sz <= UInt64(maxBytes) else {
            throw Ap2pError.transport("chunked body exceeded \(maxBytes) bytes")
        }
        out.append(try await sock.readExact(Int(sz), maxBytes: maxBytes))
        let crlf = try await sock.readExact(2, maxBytes: maxBytes)
        guard crlf == Data([0x0d, 0x0a]) else {
            throw Ap2pError.transport("malformed chunk terminator")
        }
    }
}

private func sniHostname(from hostHeader: String?, fallback: String) -> String {
    guard let raw = hostHeader?.trimmingCharacters(in: .whitespaces), !raw.isEmpty else {
        return fallback
    }
    if raw.hasPrefix("[") {
        if let end = raw.firstIndex(of: "]") {
            return String(raw[raw.index(after: raw.startIndex)..<end])
        }
        return fallback
    }
    let colons = raw.filter { $0 == ":" }.count
    if colons > 1 { return raw } // unbracketed IPv6
    return raw.split(separator: ":", maxSplits: 1).first.map(String.init) ?? fallback
}

/// Public HTTP response returned by `ap2pHttpRequest`.
public struct Ap2pHttpResponse: Sendable {
    public let status: Int
    public let headers: [String: String]
    public let body: Data
}

/// Performs an HTTP/HTTPS request obeying the SDK's transport, proxy, redirect-refusal,
/// and response-size invariants (used by optional modules such as `Ap2pWebRTC`).
public func ap2pHttpRequest(
    method: String,
    url: String,
    hostHeader: String? = nil,
    headers: [String: String] = [:],
    body: Data? = nil,
    proxy: ProxyConfig? = nil,
    allowCleartext: Bool = false,
    maxBodyBytes: Int = 65_536,
    timeoutSeconds: Int = 15
) async throws -> Ap2pHttpResponse {
    let r = try await httpRequestAsync(
        method: method,
        url: url,
        hostHeader: hostHeader,
        headers: headers,
        body: body,
        proxy: proxy,
        allowCleartext: allowCleartext,
        maxBodyBytes: maxBodyBytes,
        timeoutSeconds: timeoutSeconds
    )
    return Ap2pHttpResponse(status: r.status, headers: r.headers, body: r.body)
}

func httpRequestAsync(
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
) async throws -> HttpResponse {
    let effTimeout = timeoutSeconds.map { max(1, $0) }
    let perOpTimeout = TimeInterval(effTimeout.map { min($0, 120) } ?? kIoTimeoutSeconds)
    let resourceTimeout = TimeInterval(effTimeout ?? (kIoTimeoutSeconds * 2))
    let waitSeconds = (effTimeout.map { $0 + 5 }) ?? (kIoTimeoutSeconds * 2 + 5)
    let u = try ParsedURL.parse(url)
    try checkTransportSecurity(u, allowCleartext: allowCleartext, hasProxy: proxy != nil)
    if let h = hostHeader { try validateAsyncHeader("Host", h) }
    for (k, v) in headers { try validateAsyncHeader(k, v) }

    if u.isTLS && proxy == nil && pinnedAnchorCerts == nil && hostHeader == nil {
        guard let nsUrl = URL(string: url) else { throw Ap2pError.invalidArgument("bad url") }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = perOpTimeout
        cfg.timeoutIntervalForResource = resourceTimeout
        cfg.httpAdditionalHeaders = ["User-Agent": "ap2p", "Accept-Language": "", "Accept-Encoding": "identity"]
        var req = URLRequest(url: nsUrl, timeoutInterval: perOpTimeout)
        req.httpMethod = method
        req.httpBody = body
        if let h = hostHeader { req.setValue(h, forHTTPHeaderField: "Host") }
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }

        return try await withCheckedThrowingContinuation { cont in
            let box = OnceResume(cont)
            let delegate = AsyncUrlSessionDelegate(maxBytes: maxBodyBytes, resumeBox: box)
            let session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
            let task = session.dataTask(with: req)
            let timer = DispatchWorkItem {
                task.cancel()
                session.invalidateAndCancel()
                delegate.finishError(Ap2pError.transport("HTTP request timed out"))
            }
            box.setTimer(timer)
            kAsyncQueue.asyncAfter(deadline: .now() + .seconds(waitSeconds), execute: timer)
            task.resume()
            session.finishTasksAndInvalidate()
        }
    }

    let sock: AsyncByteStream
    if u.isTLS {
        let sni = sniHostname(from: hostHeader, fallback: u.host)
        sock = try await AsyncNwTlsStream.connect(
            targetHost: u.host,
            targetPort: u.port,
            sniHost: sni,
            proxy: proxy,
            timeoutSeconds: kIoTimeoutSeconds,
            pinnedAnchorCerts: pinnedAnchorCerts
        )
    } else {
        sock = try await AsyncTcpStream.connectProxied(targetHost: u.host, targetPort: u.port, proxy: proxy)
    }
    defer { sock.close() }
    if let effTimeout { sock.setIoTimeout(seconds: effTimeout) }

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
    if let body { req += "Content-Length: \(body.count)\r\n" }
    req += "\r\n"
    try await sock.writeAll(Data(req.utf8))
    if let body, !body.isEmpty { try await sock.writeAll(body) }

    let head = try await sock.readUntil(Data("\r\n\r\n".utf8), maxBytes: kMaxHeaderBytes)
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
        bodyData = try await readChunkedBodyAsync(sock: sock, maxBytes: maxBodyBytes)
    } else if let clStr = hm["content-length"] {
        let trimmed = clStr.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, trimmed.allSatisfy({ $0.isASCII && $0.isNumber }),
              let cl = Int(trimmed), cl >= 0, cl <= maxBodyBytes else {
            throw Ap2pError.transport("invalid or oversized Content-Length")
        }
        bodyData = try await sock.readExact(cl, maxBytes: maxBodyBytes)
    } else {
        bodyData = try await sock.readRest(maxBytes: maxBodyBytes)
    }
    return HttpResponse(status: code, headers: hm, body: bodyData)
}

private let kAsyncWsAcceptGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

private let kMaxWsQueuedBytes = 16 * 1024 * 1024

/// Non-blocking RFC 6455 WebSocket client with a single FIFO writer queue
/// (zero parked GCD threads when idle, strict frame ordering, zero interleaved writes,
/// bounded by byte cap rather than dropping frames silently).
final class AsyncWsClient: @unchecked Sendable {
    private enum OutboundItem: Sendable {
        case frame(Data)
        case close(Data)
    }

    private let sock: AsyncByteStream
    private let stateLock = NSLock()
    private var closed = false
    private var queuedBytes = 0
    private let writerCont: AsyncStream<OutboundItem>.Continuation
    private var writerTask: Task<Void, Never>?

    private init(sock: AsyncByteStream) {
        self.sock = sock
        var cont: AsyncStream<OutboundItem>.Continuation!
        let stream = AsyncStream<OutboundItem>(bufferingPolicy: .unbounded) { c in
            cont = c
        }
        self.writerCont = cont
        let s = sock
        self.writerTask = Task { [weak self] in
            for await item in stream {
                switch item {
                case .frame(let data):
                    do {
                        try await s.writeAll(data)
                        if let self {
                            self.stateLock.withLock {
                                self.queuedBytes = max(0, self.queuedBytes - data.count)
                            }
                        }
                    } catch {
                        self?.markFailedAndClose()
                        s.close()
                        return
                    }
                case .close(let data):
                    try? await s.writeAll(data)
                    s.close()
                    return
                }
            }
            s.close()
        }
    }

    deinit {
        writerCont.finish()
        writerTask?.cancel()
        sock.close()
    }

    static func connect(
        url: String,
        hostHeader: String? = nil,
        originHeader: String? = nil,
        proxy: ProxyConfig? = nil,
        allowCleartext: Bool = false,
        pinnedAnchorCerts: [SecCertificate]? = nil
    ) async throws -> AsyncWsClient {
        let u = try ParsedURL.parse(url)
        try checkTransportSecurity(u, allowCleartext: allowCleartext, hasProxy: proxy != nil)
        if let h = hostHeader { try validateAsyncHeader("Host", h) }
        if let o = originHeader { try validateAsyncHeader("Origin", o) }

        let sock: AsyncByteStream
        if u.isTLS {
            let sni = sniHostname(from: hostHeader, fallback: u.host)
            sock = try await AsyncNwTlsStream.connect(
                targetHost: u.host,
                targetPort: u.port,
                sniHost: sni,
                proxy: proxy,
                pinnedAnchorCerts: pinnedAnchorCerts
            )
        } else {
            sock = try await AsyncTcpStream.connectProxied(targetHost: u.host, targetPort: u.port, proxy: proxy)
        }
        do {
            var keyBytes = [UInt8](repeating: 0, count: 16)
            guard SecRandomCopyBytes(kSecRandomDefault, 16, &keyBytes) == errSecSuccess else {
                throw Ap2pError.transport("CSPRNG failed")
            }
            let key = Data(keyBytes).base64EncodedString()
            let expectedAccept = Data(Insecure.SHA1.hash(data: Data((key + kAsyncWsAcceptGuid).utf8))).base64EncodedString()

            var req = "GET \(u.pathAndQuery) HTTP/1.1\r\n"
            req += "Host: \(hostHeader ?? u.hostWithPort)\r\n"
            req += "Upgrade: websocket\r\n"
            req += "Connection: Upgrade\r\n"
            req += "Sec-WebSocket-Key: \(key)\r\n"
            req += "Sec-WebSocket-Version: 13\r\n"
            if let originHeader { req += "Origin: \(originHeader)\r\n" }
            req += "\r\n"
            try await sock.writeAll(Data(req.utf8))
            let head = try await sock.readUntil(Data("\r\n\r\n".utf8), maxBytes: 16_384)
            let lines = String(decoding: head, as: UTF8.self).components(separatedBy: "\r\n")
            let statusLine = lines.first ?? ""
            guard statusLine.split(separator: " ").count >= 2,
                  statusLine.split(separator: " ")[1] == "101" else {
                throw Ap2pError.transport("WebSocket upgrade rejected: \(statusLine)")
            }
            var acceptVal: String?
            var upgradeVal: String?
            var connVal: String?
            for line in lines.dropFirst() where !line.isEmpty {
                if let idx = line.firstIndex(of: ":") {
                    let k = line[..<idx].trimmingCharacters(in: .whitespaces).lowercased()
                    let v = line[line.index(after: idx)...].trimmingCharacters(in: .whitespaces)
                    if k == "sec-websocket-accept" { acceptVal = v }
                    else if k == "upgrade" { upgradeVal = v.lowercased() }
                    else if k == "connection" { connVal = v.lowercased() }
                }
            }
            guard acceptVal == expectedAccept else {
                throw Ap2pError.transport("invalid Sec-WebSocket-Accept")
            }
            guard upgradeVal == "websocket",
                  let c = connVal,
                  c.split(separator: ",").contains(where: { $0.trimmingCharacters(in: .whitespaces) == "upgrade" }) else {
                throw Ap2pError.transport("missing Upgrade/Connection websocket headers")
            }
            sock.clearReadTimeout()
            return AsyncWsClient(sock: sock)
        } catch {
            sock.close()
            throw error
        }
    }

    private func isClosed() -> Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return closed
    }

    private func markFailedAndClose() {
        stateLock.lock()
        let already = closed
        closed = true
        queuedBytes = 0
        stateLock.unlock()
        if !already {
            writerCont.finish()
            sock.close()
        }
    }

    func enqueueText(_ text: String) throws {
        let frame = try Self.buildFrame(opcode: 0x01, payload: Data(text.utf8))
        stateLock.lock()
        if closed {
            stateLock.unlock()
            throw Ap2pError.transport("WebSocket closed")
        }
        guard queuedBytes + frame.count <= kMaxWsQueuedBytes else {
            stateLock.unlock()
            markFailedAndClose()
            throw Ap2pError.transport("WebSocket outbound buffer exceeded \(kMaxWsQueuedBytes) bytes")
        }
        queuedBytes += frame.count
        let res = writerCont.yield(.frame(frame))
        stateLock.unlock()
        if case .terminated = res {
            markFailedAndClose()
            throw Ap2pError.transport("WebSocket closed")
        }
        if case .dropped = res {
            markFailedAndClose()
            throw Ap2pError.transport("WebSocket outbound queue dropped frame")
        }
    }

    func sendText(_ text: String) async throws {
        try enqueueText(text)
    }

    func sendPong(_ payload: Data) async throws {
        guard payload.count <= 125 else { throw Ap2pError.transport("pong payload too large") }
        let frame = try Self.buildFrame(opcode: 0x0A, payload: payload)
        stateLock.withLock {
            guard !closed, queuedBytes + frame.count <= kMaxWsQueuedBytes else { return }
            queuedBytes += frame.count
            _ = writerCont.yield(.frame(frame))
        }
    }

    func sendClose() {
        stateLock.lock()
        let already = closed
        closed = true
        queuedBytes = 0
        stateLock.unlock()
        if !already {
            if let frame = try? Self.buildFrame(opcode: 0x08, payload: Data()) {
                _ = writerCont.yield(.close(frame))
            }
            writerCont.finish()
        }
    }

    private static func buildFrame(opcode: UInt8, payload: Data) throws -> Data {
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
        return frame
    }

    func readTextMessage() async throws -> String? {
        var assembled = Data()
        var assembling = false
        while !isClosed() {
            let hdr = try await sock.readExact(2)
            let fin = (hdr[0] & 0x80) != 0
            let rsv = hdr[0] & 0x70
            let opcode = hdr[0] & 0x0f
            let masked = (hdr[1] & 0x80) != 0
            guard rsv == 0 else { throw Ap2pError.transport("non-zero WebSocket RSV bits") }
            guard !masked else { throw Ap2pError.transport("masked server WebSocket frame rejected") }
            var len = UInt64(hdr[1] & 0x7f)
            if len == 126 {
                let ext = try await sock.readExact(2)
                len = (UInt64(ext[0]) << 8) | UInt64(ext[1])
            } else if len == 127 {
                let ext = try await sock.readExact(8)
                guard (ext[0] & 0x80) == 0 else {
                    throw Ap2pError.transport("invalid 64-bit WebSocket frame length")
                }
                len = 0
                for b in ext { len = (len << 8) | UInt64(b) }
            }
            if opcode >= 0x08 {
                guard fin && len <= 125 else { throw Ap2pError.transport("invalid WebSocket control frame") }
            }
            guard len <= UInt64(kMaxWsMessageBytes) else {
                throw Ap2pError.transport("WebSocket frame too large")
            }
            let payload = len > 0 ? try await sock.readExact(Int(len)) : Data()
            switch opcode {
            case 0x08:
                return nil
            case 0x09:
                try? await sendPong(payload)
            case 0x0A:
                continue
            case 0x01:
                guard !assembling else { throw Ap2pError.transport("unexpected text frame during fragmentation") }
                if fin {
                    guard let s = String(bytes: payload, encoding: .utf8) else {
                        throw Ap2pError.transport("invalid UTF-8 in WebSocket text frame")
                    }
                    return s
                }
                assembling = true
                assembled = payload
            case 0x00:
                guard assembling else { throw Ap2pError.transport("unexpected continuation frame") }
                guard assembled.count + payload.count <= kMaxWsMessageBytes else {
                    throw Ap2pError.transport("WebSocket message exceeded \(kMaxWsMessageBytes) bytes")
                }
                assembled.append(payload)
                if fin {
                    guard let s = String(bytes: assembled, encoding: .utf8) else {
                        throw Ap2pError.transport("invalid UTF-8 in fragmented WebSocket text frame")
                    }
                    return s
                }
            default:
                throw Ap2pError.transport("unsupported WebSocket opcode \(opcode)")
            }
        }
        return nil
    }
}
