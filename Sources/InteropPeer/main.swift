import Foundation
import Ap2p
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

let dtlsFp = "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F"

final class TcpDcStats: @unchecked Sendable {
    private let lock = NSLock()
    var textFrames = 0
    var binaryFrames = 0
    var dcOpened = false
    private var peerVerified = false
    private var bundleSent = false
    var onReadyToSendBundle: (@Sendable () -> Void)?

    func markOpen() {
        var fire: (@Sendable () -> Void)?
        lock.lock()
        dcOpened = true
        if peerVerified && !bundleSent {
            bundleSent = true
            fire = onReadyToSendBundle
        }
        lock.unlock()
        fire?()
    }
    func markPeerVerified() {
        var fire: (@Sendable () -> Void)?
        lock.lock()
        peerVerified = true
        if dcOpened && !bundleSent {
            bundleSent = true
            fire = onReadyToSendBundle
        }
        lock.unlock()
        fire?()
    }
    func setOnReady(_ cb: @escaping @Sendable () -> Void) {
        var fireNow = false
        lock.lock()
        onReadyToSendBundle = cb
        if dcOpened && peerVerified && !bundleSent {
            bundleSent = true
            fireNow = true
        }
        lock.unlock()
        if fireNow { cb() }
    }
    func incText() { lock.lock(); textFrames += 1; lock.unlock() }
    func incBin() { lock.lock(); binaryFrames += 1; lock.unlock() }
    func snapshot() -> (Int, Int) { lock.lock(); defer { lock.unlock() }; return (textFrames, binaryFrames) }
}

final class TcpDcAdapter: RtcPeerAdapter, @unchecked Sendable {
    private let callbacks: RtcCallbacks
    private let stats: TcpDcStats
    private let lock = NSLock()
    private var sockFd: Int32 = -1
    private var listenFd: Int32 = -1
    private var closed = false
    private var readBuf = Data()

    init(callbacks: RtcCallbacks, stats: TcpDcStats) {
        self.callbacks = callbacks
        self.stats = stats
    }

    private func makeSdp(role: String, port: UInt16) -> String {
        "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nt=0 0\r\nc=IN IP4 192.0.2.10\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 \(dtlsFp)\r\na=setup:\(role)\r\na=mid:0\r\na=sctp-port:\(port)\r\n"
    }

    func createOffer() {
        let lfd = socket(AF_INET, SOCK_STREAM, 0)
        precondition(lfd >= 0, "tcp socket failed")
        var yes: Int32 = 1
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        #if canImport(Darwin)
        _ = Darwin.setsockopt(lfd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        #endif
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(lfd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        precondition(bindRes == 0, "tcp bind failed")
        precondition(Darwin.listen(lfd, 1) == 0, "tcp listen failed")
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(lfd, $0, &len)
            }
        }
        let port = UInt16(bigEndian: addr.sin_port)
        lock.lock(); listenFd = lfd; lock.unlock()

        DispatchQueue.global().async { [weak self] in
            let cfd = Darwin.accept(lfd, nil, nil)
            guard let self else {
                if cfd >= 0 { Darwin.close(cfd) }
                return
            }
            self.lock.lock()
            let shouldCloseListener = (self.listenFd == lfd)
            if shouldCloseListener { self.listenFd = -1 }
            self.lock.unlock()
            if shouldCloseListener { Darwin.close(lfd) }
            guard cfd >= 0 else { return }
            #if canImport(Darwin)
            var noSig: Int32 = 1
            let rc = Darwin.setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &noSig, socklen_t(MemoryLayout<Int32>.size))
            if rc != 0 {
                let err = errno
                fputs("FAIL: offerer setsockopt SO_NOSIGPIPE failed (errno \(err))\n", stderr)
                Darwin.close(cfd)
                self.callbacks.onDcClosed()
                return
            }
            #endif
            self.attachSocket(cfd)
        }

        callbacks.onLocalOffer(makeSdp(role: "actpass", port: port))
        callbacks.onLocalIceCandidate(IceCandidatePayload(candidate: "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host", sdpMid: "0", sdpMLineIndex: 0))
        callbacks.onLocalIceCandidate(IceCandidatePayload(candidate: "candidate:2 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.10 rport 54321", sdpMid: "0", sdpMLineIndex: 0))
    }

    func createAnswer(remoteSdp: String) {
        if remoteSdp.contains("192.0.2.10") || !remoteSdp.contains("c=IN IP4 0.0.0.0") {
            fputs("FAIL: remote offer SDP leaked IP or missing normalized c=: \(remoteSdp)\n", stderr)
            exit(1)
        }
        guard let line = remoteSdp.components(separatedBy: "\r\n").first(where: { $0.hasPrefix("a=sctp-port:") }),
              let port = UInt16(line.dropFirst("a=sctp-port:".count)) else {
            fputs("FAIL: missing a=sctp-port in offer SDP\n", stderr)
            exit(1)
        }
        let cfd = socket(AF_INET, SOCK_STREAM, 0)
        precondition(cfd >= 0, "answerer TCP DC socket failed")
        #if canImport(Darwin)
        var noSig: Int32 = 1
        let sigRc = Darwin.setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &noSig, socklen_t(MemoryLayout<Int32>.size))
        precondition(sigRc == 0, "SO_NOSIGPIPE failed")
        #endif
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(cfd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        precondition(rc == 0, "answerer TCP DC connect failed")
        callbacks.onLocalAnswer(makeSdp(role: "active", port: port))
        callbacks.onLocalIceCandidate(IceCandidatePayload(candidate: "candidate:1 1 udp 2122260223 192.0.2.10 54322 typ host", sdpMid: "0", sdpMLineIndex: 0))
        callbacks.onLocalIceCandidate(IceCandidatePayload(candidate: "candidate:2 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.10 rport 54322", sdpMid: "0", sdpMLineIndex: 0))
        attachSocket(cfd)
    }

    func setRemoteAnswer(remoteSdp: String) {
        if remoteSdp.contains("192.0.2.10") || !remoteSdp.contains("c=IN IP4 0.0.0.0") {
            fputs("FAIL: remote answer SDP leaked IP\n", stderr)
            exit(1)
        }
    }

    func addIceCandidate(_ candidate: IceCandidatePayload?) {
        if let c = candidate?.candidate, (c.contains("192.0.2.10") || c.contains("typ host")) {
            fputs("FAIL: received unscrubbed ICE candidate: \(c)\n", stderr)
            exit(1)
        }
    }

    private func attachSocket(_ fd: Int32) {
        lock.lock()
        if closed { lock.unlock(); Darwin.close(fd); return }
        sockFd = fd
        lock.unlock()
        // Fire onDcOpen BEFORE starting read loop so RoomEngine knows DC is open.
        callbacks.onDcOpen()
        stats.markOpen()
        DispatchQueue.global().async { [weak self] in
            self?.readLoop(fd: fd)
        }
    }

    private func readExact(fd: Int32, count: Int) -> Data? {
        while readBuf.count < count {
            var tmp = [UInt8](repeating: 0, count: 16_384)
            let n = Darwin.recv(fd, &tmp, tmp.count, 0)
            if n <= 0 { return nil }
            readBuf.append(contentsOf: tmp[0..<n])
        }
        let out = Data(readBuf.prefix(count))
        readBuf.removeFirst(count)
        return out
    }

    private func readLoop(fd: Int32) {
        while true {
            guard let hdr = readExact(fd: fd, count: 5) else { break }
            let kind = hdr[0]
            let len = (Int(hdr[1]) << 24) | (Int(hdr[2]) << 16) | (Int(hdr[3]) << 8) | Int(hdr[4])
            guard let payload = readExact(fd: fd, count: len) else { break }
            if kind == 0 {
                stats.incText()
                callbacks.onDcText(String(decoding: payload, as: UTF8.self))
            } else {
                stats.incBin()
                callbacks.onDcBinary(payload)
            }
        }
        callbacks.onDcClosed()
    }

    private func writeFrame(kind: UInt8, payload: Data) {
        lock.lock()
        let fd = sockFd
        let isClosed = closed
        if fd < 0 || isClosed { lock.unlock(); return }
        var frame = Data(capacity: 5 + payload.count)
        frame.append(kind)
        let n = UInt32(payload.count)
        frame.append(UInt8((n >> 24) & 0xff))
        frame.append(UInt8((n >> 16) & 0xff))
        frame.append(UInt8((n >> 8) & 0xff))
        frame.append(UInt8(n & 0xff))
        frame.append(payload)
        frame.withUnsafeBytes { raw in
            var sent = 0
            while sent < raw.count {
                let w = Darwin.send(fd, raw.baseAddress!.advanced(by: sent), raw.count - sent, 0)
                if w <= 0 { break }
                sent += w
            }
        }
        lock.unlock()
    }

    func sendText(_ text: String) { writeFrame(kind: 0, payload: Data(text.utf8)) }
    func sendBinary(_ data: Data) { writeFrame(kind: 1, payload: data) }

    func close() {
        lock.lock()
        closed = true
        if sockFd >= 0 { Darwin.shutdown(sockFd, SHUT_RDWR); Darwin.close(sockFd); sockFd = -1 }
        if listenFd >= 0 { Darwin.close(listenFd); listenFd = -1 }
        lock.unlock()
    }

    deinit {
        close()
    }
}

func arg(_ name: String) -> String {
    let flag = "--\(name)"
    let args = CommandLine.arguments
    guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else {
        fputs("missing flag \(flag)\n", stderr)
        exit(2)
    }
    return args[idx + 1]
}

func binPayload() -> Data {
    Data((0..<512).map { UInt8(($0 * 17 + 0x42) & 0xff) })
}

func chunkPayload() -> Data {
    Data((0..<70_000).map { UInt8(($0 * 37 + 13) & 0xff) })
}

@main
struct InteropPeer {
    static func main() async {
        do {
            try await run()
            exit(0)
        } catch {
            fputs("interop_peer error: \(error)\n", stderr)
            exit(1)
        }
    }

    static func run() async throws {
        let role = arg("role")
        let url = arg("url").trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let host = arg("host")
        let namespace = arg("namespace")
        let channelLabel = arg("channel-label")
        let secretB64 = arg("secret")
        let outFile = arg("out")
        let label = arg("label")

        let cfg = try NamespaceConfig(namespace: namespace, channelLabel: channelLabel)
        let secret = try RoomSecret.fromBase64Url(secretB64)
        let identity = try HybridIdentity.generate(config: cfg)
        let myFp = try identity.fingerprint()
        let myBundle = PrivateBundle.generate()
        let myBundleId = try myBundle.sign(with: identity, config: cfg)
        let myPubB64 = try myBundle.publicBundleBase64Url(bundleIdJSON: myBundleId)

        let stats = TcpDcStats()
        let rtcFactory: RtcFactory = { _, _, _, _, callbacks in
            TcpDcAdapter(callbacks: callbacks, stats: stats)
        }

        let wsUrl = url
            .replacingOccurrences(of: "http://", with: "ws://")
            .replacingOccurrences(of: "https://", with: "wss://") + "/ws"
        let opts = RoomOptions(
            wsUrl: wsUrl,
            config: cfg,
            secret: secret,
            identity: identity,
            ipPrivacy: .trustedDirect,
            hasTurnServers: true,
            hostHeader: host,
            rtcFactory: rtcFactory
        )
        let (room, events) = try await Room.connect(opts)
        let mbx = try MailboxClient(
            baseUrl: url,
            config: cfg,
            secret: secret,
            rotation: .dailyUtc(lookbackDays: 1),
            hostHeader: host
        )
        let context = "interop-session/v1"

        let deadlineTask = Task.detached {
            do {
                try await Task.sleep(nanoseconds: 25_000_000_000)
                fputs("FAIL: \(role) timeout\n", stderr)
                exit(1)
            } catch {
                return
            }
        }
        defer { deadlineTask.cancel() }

        if role == "sender" {
            var peerFp: Fingerprint?
            var sess: Session?
            var safety = ""
            var sentData = false
            var gotS2 = false
            for await ev in events {
                switch ev {
                case .peerVerified(_, let fp, _, _):
                    peerFp = fp
                case .message(_, let payloadJSON):
                    guard let obj = (try? JSONSerialization.jsonObject(with: Data(payloadJSON.utf8))) as? [String: Any],
                          let t = obj["t"] as? String else { continue }
                    if t == "bundle", let b64 = obj["b"] as? String {
                        guard let pbJSON = parsePublicBundleBase64Url(b64) else { throw Ap2pError.crypto("bad bundle") }
                        if !sentData {
                            sentData = true
                            _ = try await mbx.depositJson(["kind_tag": "mailbox", "from": label])
                            try await room.sendJson(["t": "msg", "from": label])
                            try await room.sendBinary(binPayload())
                            try await room.sendBinary(chunkPayload())
                        }
                        let s = try Session.begin(config: cfg, me: myBundle, theirBundleJSON: pbJSON, context: context, myIdJSON: myBundleId)
                        let s1 = try s.seal(plaintext: Data("pq-start-\(label)".utf8), theirBundleJSON: pbJSON, context: context)
                        safety = try s.safetyNumber()
                        sess = s
                        try await room.sendJson(["t": "s1", "env": s1.base64EncodedString()])
                    } else if t == "s2", let envB64 = obj["env"] as? String, let env = Data(base64Encoded: envB64), let s = sess {
                        if case .opened(let pt) = try s.open(envelope: env) {
                            let txt = String(decoding: pt, as: UTF8.self)
                            guard txt.hasPrefix("pq-reply-") else { throw Ap2pError.crypto("bad s2 text") }
                            gotS2 = true
                        } else {
                            throw Ap2pError.crypto("s2 open failed")
                        }
                    }
                default: break
                }
                if gotS2 { break }
            }
            guard let fp = peerFp else { throw Ap2pError.crypto("missing peer fp") }
            let (tf, bf) = stats.snapshot()
            let report: [String: Any] = [
                "role": "sender",
                "label": label,
                "self_fp_hex": myFp.hex,
                "self_fp_emoji": myFp.emoji,
                "peer_fp_hex": fp.hex,
                "peer_fp_emoji": fp.emoji,
                "safety_number": safety,
                "dc_text_frames": tf,
                "dc_binary_frames": bf,
            ]
            try JSONSerialization.data(withJSONObject: report, options: .prettyPrinted).write(to: URL(fileURLWithPath: outFile))
            deadlineTask.cancel()
            await room.close()
        } else {
            var peerFp: Fingerprint?
            var gotMsg = false
            var gotBin = false
            var gotChunk = false
            var gotMbx = false
            var gotS1 = false
            var safety = ""
            let wantBin = binPayload()
            let wantChunk = chunkPayload()

            stats.setOnReady {
                Task { try? await room.sendJson(["t": "bundle", "b": myPubB64]) }
            }

            for await ev in events {
                switch ev {
                case .peerVerified(_, let fp, _, _):
                    peerFp = fp
                    stats.markPeerVerified()
                case .message(_, let payloadJSON):
                    guard let obj = (try? JSONSerialization.jsonObject(with: Data(payloadJSON.utf8))) as? [String: Any],
                          let t = obj["t"] as? String else { continue }
                    if t == "msg" {
                        gotMsg = true
                        for _ in 0..<20 {
                            let polled = try await mbx.poll()
                            if polled.contains(where: { s in
                                guard let o = (try? JSONSerialization.jsonObject(with: Data(s.utf8))) as? [String: Any] else { return false }
                                return ((o["payload"] as? [String: Any])?["kind_tag"] as? String) == "mailbox"
                            }) {
                                gotMbx = true
                                break
                            }
                            try? await Task.sleep(nanoseconds: 100_000_000)
                        }
                        guard gotMbx else { throw Ap2pError.transport("missing mailbox deposit") }
                    } else if t == "s1", let envB64 = obj["env"] as? String, let env = Data(base64Encoded: envB64) {
                        guard let acc = try Session.accept(config: cfg, me: myBundle, envelope: env, context: context, myIdJSON: myBundleId) else {
                            throw Ap2pError.crypto("failed to accept s1")
                        }
                        guard String(decoding: acc.plaintext, as: UTF8.self).hasPrefix("pq-start-") else {
                            throw Ap2pError.crypto("bad s1 text")
                        }
                        safety = try acc.session.safetyNumber()
                        try acc.session.prepareResponderTurn()
                        let s2 = try acc.session.seal(plaintext: Data("pq-reply-\(label)".utf8))
                        try await room.sendJson(["t": "s2", "env": s2.base64EncodedString()])
                        gotS1 = true
                    }
                case .binary(_, let data):
                    if data.count == wantBin.count {
                        guard data == wantBin else { throw Ap2pError.crypto("bin mismatch") }
                        gotBin = true
                    } else if data.count == wantChunk.count {
                        guard data == wantChunk else { throw Ap2pError.crypto("chunk mismatch") }
                        gotChunk = true
                    } else {
                        throw Ap2pError.crypto("unexpected bin len \(data.count)")
                    }
                default: break
                }
                if gotMsg && gotBin && gotChunk && gotMbx && gotS1 { break }
            }
            guard let fp = peerFp else { throw Ap2pError.crypto("missing peer fp") }
            let (tf, bf) = stats.snapshot()
            let report: [String: Any] = [
                "role": "receiver",
                "label": label,
                "self_fp_hex": myFp.hex,
                "self_fp_emoji": myFp.emoji,
                "peer_fp_hex": fp.hex,
                "peer_fp_emoji": fp.emoji,
                "safety_number": safety,
                "dc_text_frames": tf,
                "dc_binary_frames": bf,
            ]
            try JSONSerialization.data(withJSONObject: report, options: .prettyPrinted).write(to: URL(fileURLWithPath: outFile))
            deadlineTask.cancel()
            await room.close()
        }
    }
}
