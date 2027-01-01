import Foundation
import Ap2p
@preconcurrency import WebRTC

/// ICE server credentials passed to `RTCPeerConnection`.
public struct WebRTCIceServer: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    public let urls: [String]
    public let username: String
    public let credential: String

    public init(urls: [String], username: String = "", credential: String = "") {
        self.urls = urls
        self.username = username
        self.credential = credential
    }

    public var description: String { "WebRTCIceServer(urls: \(urls.count), <redacted>)" }
    public var debugDescription: String { description }
}

/// Fetches and caches short-lived TURN credentials from `GET <baseUrl>/turn-credentials`
/// through `ap2pHttpRequest` (no redirects, no disk cache, proxy-aware, 64 KiB cap).
public actor TurnCredentialsProvider {
    private let baseUrl: String
    private let originHeader: String?
    private let hostHeader: String?
    private let bearerToken: String?
    private let proxy: ProxyConfig?
    private let allowCleartext: Bool
    private let renewBeforeSeconds: TimeInterval
    private var cached: [WebRTCIceServer] = []
    private var expiresAt: Date = .distantPast

    public init(
        baseUrl: String,
        originHeader: String? = nil,
        hostHeader: String? = nil,
        bearerToken: String? = nil,
        proxy: ProxyConfig? = nil,
        allowCleartext: Bool = false,
        renewBeforeSeconds: TimeInterval = 60
    ) {
        self.baseUrl = baseUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        self.originHeader = originHeader
        self.hostHeader = hostHeader
        self.bearerToken = bearerToken
        self.proxy = proxy
        self.allowCleartext = allowCleartext
        self.renewBeforeSeconds = max(0, renewBeforeSeconds)
    }

    public func servers() async throws -> [WebRTCIceServer] {
        if !cached.isEmpty && expiresAt.timeIntervalSinceNow > renewBeforeSeconds {
            return cached
        }
        var headers: [String: String] = [:]
        if let originHeader, !originHeader.isEmpty {
            headers["Origin"] = originHeader
        }
        if let bearerToken, !bearerToken.isEmpty {
            headers["Authorization"] = "Bearer \(bearerToken)"
        }
        let resp = try await ap2pHttpRequest(
            method: "GET",
            url: "\(baseUrl)/turn-credentials",
            hostHeader: hostHeader,
            headers: headers,
            body: nil,
            proxy: proxy,
            allowCleartext: allowCleartext,
            maxBodyBytes: 65_536,
            timeoutSeconds: 15
        )
        guard (200..<300).contains(resp.status) else {
            throw Ap2pError.http(resp.status, String(decoding: resp.body, as: UTF8.self))
        }
        guard let obj = try JSONSerialization.jsonObject(with: resp.body) as? [String: Any] else {
            throw Ap2pError.transport("invalid turn-credentials JSON")
        }
        let inner = (obj["credentials"] as? [String: Any]) ?? obj
        let rawUrls: [String]
        if let arr = inner["urls"] as? [String] {
            rawUrls = arr
        } else if let s = inner["urls"] as? String {
            rawUrls = [s]
        } else {
            throw Ap2pError.transport("missing urls in turn-credentials")
        }
        let urls = rawUrls.filter {
            let l = $0.lowercased()
            return l.hasPrefix("turn:") || l.hasPrefix("turns:")
        }
        guard !urls.isEmpty else {
            throw Ap2pError.transport("no valid turn:/turns: URLs in turn-credentials")
        }
        let username = (inner["username"] as? String) ?? ""
        let credential = (inner["credential"] as? String) ?? ""
        guard !username.isEmpty, !credential.isEmpty else {
            throw Ap2pError.transport("empty TURN username or credential in turn-credentials")
        }
        let rawTtl = (inner["ttl"] as? Double) ?? (inner["ttl"] as? Int).map(Double.init) ?? 3600
        let ttl = rawTtl.isFinite ? max(60, min(rawTtl, 86_400)) : 3600
        let list = [WebRTCIceServer(urls: urls, username: username, credential: credential)]
        self.cached = list
        self.expiresAt = Date().addingTimeInterval(ttl)
        return list
    }

    public func currentServers() -> [WebRTCIceServer] {
        cached
    }
}

/// Optional `WebRTC`-backed `RtcPeerAdapter` honoring `relayOnly` ICE transport gating.
public final class WebRTCPeerAdapter: NSObject, RtcPeerAdapter, @unchecked Sendable, RTCPeerConnectionDelegate, RTCDataChannelDelegate {
    private static let sharedFactory: RTCPeerConnectionFactory = {
        RTCInitializeSSL()
        return RTCPeerConnectionFactory()
    }()

    private let pc: RTCPeerConnection
    private let channel: RTCDataChannel
    private let callbacks: RtcCallbacks
    private let iceRestart: Bool
    private let lock = NSLock()
    private var closed = false

    public init?(
        channelLabel: String,
        iceServers: [WebRTCIceServer],
        relayOnly: Bool,
        iceRestart: Bool,
        continualGathering: Bool = true,
        callbacks: RtcCallbacks
    ) {
        let config = RTCConfiguration()
        config.sdpSemantics = .unifiedPlan
        config.iceServers = iceServers.map {
            RTCIceServer(urlStrings: $0.urls, username: $0.username, credential: $0.credential)
        }
        config.iceTransportPolicy = relayOnly ? .relay : .all
        config.continualGatheringPolicy = continualGathering ? .gatherContinually : .gatherOnce
        config.bundlePolicy = .maxBundle
        config.rtcpMuxPolicy = .require

        let constraints = RTCMediaConstraints(mandatoryConstraints: nil, optionalConstraints: nil)
        guard let pc = Self.sharedFactory.peerConnection(with: config, constraints: constraints, delegate: nil) else {
            return nil
        }
        let dcConfig = RTCDataChannelConfiguration()
        dcConfig.isNegotiated = true
        dcConfig.channelId = 0
        dcConfig.isOrdered = true
        guard let channel = pc.dataChannel(forLabel: channelLabel, configuration: dcConfig) else {
            pc.close()
            return nil
        }
        self.pc = pc
        self.channel = channel
        self.callbacks = callbacks
        self.iceRestart = iceRestart
        super.init()
        pc.delegate = self
        channel.delegate = self
    }

    public func createOffer() {
        guard !isClosed() else { return }
        let mandatory: [String: String]? = iceRestart ? [kRTCMediaConstraintsIceRestart: kRTCMediaConstraintsValueTrue] : nil
        let constraints = RTCMediaConstraints(mandatoryConstraints: mandatory, optionalConstraints: nil)
        pc.offer(for: constraints) { [weak self] sdp, _ in
            guard let self, !self.isClosed(), let sdp else { return }
            self.pc.setLocalDescription(sdp) { [weak self] err in
                guard let self, !self.isClosed(), err == nil else { return }
                self.callbacks.onLocalOffer(sdp.sdp)
            }
        }
    }

    public func createAnswer(remoteSdp: String) {
        guard !isClosed() else { return }
        let remote = RTCSessionDescription(type: .offer, sdp: remoteSdp)
        pc.setRemoteDescription(remote) { [weak self] err in
            guard let self, !self.isClosed(), err == nil else { return }
            let constraints = RTCMediaConstraints(mandatoryConstraints: nil, optionalConstraints: nil)
            self.pc.answer(for: constraints) { [weak self] sdp, _ in
                guard let self, !self.isClosed(), let sdp else { return }
                self.pc.setLocalDescription(sdp) { [weak self] err in
                    guard let self, !self.isClosed(), err == nil else { return }
                    self.callbacks.onLocalAnswer(sdp.sdp)
                }
            }
        }
    }

    public func setRemoteAnswer(remoteSdp: String) {
        let remote = RTCSessionDescription(type: .answer, sdp: remoteSdp)
        pc.setRemoteDescription(remote) { _ in }
    }

    public func addIceCandidate(_ candidate: IceCandidatePayload?) {
        guard let candidate else { return }
        let rtcCand = RTCIceCandidate(
            sdp: candidate.candidate,
            sdpMLineIndex: Int32(candidate.sdpMLineIndex ?? 0),
            sdpMid: candidate.sdpMid
        )
        pc.add(rtcCand) { _ in }
    }

    public func sendText(_ text: String) {
        guard channel.readyState == .open else { return }
        _ = channel.sendData(RTCDataBuffer(data: Data(text.utf8), isBinary: false))
    }

    public func sendBinary(_ data: Data) {
        guard channel.readyState == .open else { return }
        _ = channel.sendData(RTCDataBuffer(data: data, isBinary: true))
    }

    public func close() {
        lock.lock()
        let already = closed
        closed = true
        lock.unlock()
        guard !already else { return }
        channel.close()
        pc.close()
    }

    // MARK: - RTCPeerConnectionDelegate

    public func peerConnection(_ peerConnection: RTCPeerConnection, didChange stateChanged: RTCSignalingState) {}
    public func peerConnection(_ peerConnection: RTCPeerConnection, didAdd stream: RTCMediaStream) {}
    public func peerConnection(_ peerConnection: RTCPeerConnection, didRemove stream: RTCMediaStream) {}
    public func peerConnectionShouldNegotiate(_ peerConnection: RTCPeerConnection) {}
    public func peerConnection(_ peerConnection: RTCPeerConnection, didChange newState: RTCIceConnectionState) {}
    public func peerConnection(_ peerConnection: RTCPeerConnection, didRemove candidates: [RTCIceCandidate]) {}
    public func peerConnection(_ peerConnection: RTCPeerConnection, didOpen dataChannel: RTCDataChannel) {}

    public func peerConnection(_ peerConnection: RTCPeerConnection, didChange newState: RTCIceGatheringState) {
        guard !isClosed() else { return }
        if newState == .complete {
            callbacks.onLocalIceCandidate(nil)
        }
    }

    public func peerConnection(_ peerConnection: RTCPeerConnection, didGenerate candidate: RTCIceCandidate) {
        guard !isClosed() else { return }
        callbacks.onLocalIceCandidate(
            IceCandidatePayload(
                candidate: candidate.sdp,
                sdpMid: candidate.sdpMid,
                sdpMLineIndex: UInt32(max(0, candidate.sdpMLineIndex))
            )
        )
    }

    private func isClosed() -> Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    public func peerConnection(_ peerConnection: RTCPeerConnection, didChange newState: RTCPeerConnectionState) {
        guard !isClosed() else { return }
        if newState == .failed || newState == .closed {
            callbacks.onDcClosed()
        }
    }

    // MARK: - RTCDataChannelDelegate

    public func dataChannelDidChangeState(_ dataChannel: RTCDataChannel) {
        guard !isClosed() else { return }
        switch dataChannel.readyState {
        case .open: callbacks.onDcOpen()
        case .closed: callbacks.onDcClosed()
        default: break
        }
    }

    public func dataChannel(_ dataChannel: RTCDataChannel, didReceiveMessageWith buffer: RTCDataBuffer) {
        guard !isClosed() else { return }
        if buffer.isBinary {
            callbacks.onDcBinary(buffer.data)
        } else {
            callbacks.onDcText(String(decoding: buffer.data, as: UTF8.self))
        }
    }
}

private final class NullRtcPeerAdapter: RtcPeerAdapter, @unchecked Sendable {
    func createOffer() {}
    func createAnswer(remoteSdp: String) {}
    func setRemoteAnswer(remoteSdp: String) {}
    func addIceCandidate(_ candidate: IceCandidatePayload?) {}
    func sendText(_ text: String) {}
    func sendBinary(_ data: Data) {}
    func close() {}
}

/// Builds an `RtcFactory` backed by `WebRTCPeerAdapter` (`stasel/WebRTC`).
public func makeWebRTCRtcFactory(
    iceServers: @escaping @Sendable () -> [WebRTCIceServer] = { [] },
    continualGathering: Bool = true
) -> RtcFactory {
    { _, channelLabel, relayOnly, iceRestart, callbacks in
        WebRTCPeerAdapter(
            channelLabel: channelLabel,
            iceServers: iceServers(),
            relayOnly: relayOnly,
            iceRestart: iceRestart,
            continualGathering: continualGathering,
            callbacks: callbacks
        ) ?? NullRtcPeerAdapter()
    }
}
