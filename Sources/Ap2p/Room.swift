import Foundation
import Ap2pFfi

private let kMaxRosterPeers = 4096
private let kMaxDataEvents = 512
private let kMultiConnectSettleNs: UInt64 = 250_000_000

public struct RoomEndpoint: Sendable {
    public var wsUrl: String
    public var hostHeader: String?
    public var originHeader: String?
    public var proxy: ProxyConfig?
    public var allowCleartext: Bool

    public init(
        wsUrl: String,
        hostHeader: String? = nil,
        originHeader: String? = nil,
        proxy: ProxyConfig? = nil,
        allowCleartext: Bool = false
    ) {
        self.wsUrl = wsUrl
        self.hostHeader = hostHeader
        self.originHeader = originHeader
        self.proxy = proxy
        self.allowCleartext = allowCleartext
    }
}

public protocol RtcPeerAdapter: AnyObject, Sendable {
    func createOffer()
    func createAnswer(remoteSdp: String)
    func setRemoteAnswer(remoteSdp: String)
    func addIceCandidate(_ candidate: IceCandidatePayload?)
    func sendText(_ text: String)
    func sendBinary(_ data: Data)
    func close()
}

public final class RtcCallbacks: @unchecked Sendable {
    public let onLocalOffer: @Sendable (String) -> Void
    public let onLocalAnswer: @Sendable (String) -> Void
    public let onLocalIceCandidate: @Sendable (IceCandidatePayload?) -> Void
    public let onDcOpen: @Sendable () -> Void
    public let onDcClosed: @Sendable () -> Void
    public let onDcText: @Sendable (String) -> Void
    public let onDcBinary: @Sendable (Data) -> Void

    public init(
        onLocalOffer: @escaping @Sendable (String) -> Void,
        onLocalAnswer: @escaping @Sendable (String) -> Void,
        onLocalIceCandidate: @escaping @Sendable (IceCandidatePayload?) -> Void,
        onDcOpen: @escaping @Sendable () -> Void,
        onDcClosed: @escaping @Sendable () -> Void,
        onDcText: @escaping @Sendable (String) -> Void,
        onDcBinary: @escaping @Sendable (Data) -> Void
    ) {
        self.onLocalOffer = onLocalOffer
        self.onLocalAnswer = onLocalAnswer
        self.onLocalIceCandidate = onLocalIceCandidate
        self.onDcOpen = onDcOpen
        self.onDcClosed = onDcClosed
        self.onDcText = onDcText
        self.onDcBinary = onDcBinary
    }
}

public typealias RtcFactory = @Sendable (
    _ peerId: String,
    _ channelLabel: String,
    _ relayOnly: Bool,
    _ iceRestart: Bool,
    _ callbacks: RtcCallbacks
) -> RtcPeerAdapter

public enum CoverSchedule: String, Sendable {
    case steady = "steady"
    case poisson = "poisson"
}

public struct CoverTrafficConfig: Sendable {
    public var enabled: Bool?
    public var schedule: CoverSchedule?
    public var intervalMs: UInt64?
    public var jitterMs: UInt64?
    public var minPadBytes: Int?
    public var maxPadBytes: Int?
    public var maxBytesPerSec: Int?
    public var suppressWhenActive: Bool?
    public var shapeRealTraffic: Bool?

    public init(
        enabled: Bool? = nil,
        schedule: CoverSchedule? = nil,
        intervalMs: UInt64? = nil,
        jitterMs: UInt64? = nil,
        minPadBytes: Int? = nil,
        maxPadBytes: Int? = nil,
        maxBytesPerSec: Int? = nil,
        suppressWhenActive: Bool? = nil,
        shapeRealTraffic: Bool? = nil
    ) {
        self.enabled = enabled
        self.schedule = schedule
        self.intervalMs = intervalMs
        self.jitterMs = jitterMs
        self.minPadBytes = minPadBytes
        self.maxPadBytes = maxPadBytes
        self.maxBytesPerSec = maxBytesPerSec
        self.suppressWhenActive = suppressWhenActive
        self.shapeRealTraffic = shapeRealTraffic
    }

    func toDict() -> [String: Any] {
        var d: [String: Any] = [:]
        if let enabled { d["enabled"] = enabled }
        if let schedule { d["schedule"] = schedule.rawValue }
        if let intervalMs { d["interval_ms"] = intervalMs }
        if let jitterMs { d["jitter_ms"] = jitterMs }
        if let minPadBytes { d["min_pad_bytes"] = minPadBytes }
        if let maxPadBytes { d["max_pad_bytes"] = maxPadBytes }
        if let maxBytesPerSec { d["max_bytes_per_sec"] = maxBytesPerSec }
        if let suppressWhenActive { d["suppress_when_active"] = suppressWhenActive }
        if let shapeRealTraffic { d["shape_real_traffic"] = shapeRealTraffic }
        return d
    }
}

public struct RoomOptions: Sendable {
    public var wsUrl: String
    public var endpoints: [RoomEndpoint]
    public var config: NamespaceConfig
    public var secret: RoomSecret
    public var peerId: String?
    public var identity: HybridIdentity?
    /// Defaults to `.trustedDirect` (default-deny `allowsDirect = false`).
    public var ipPrivacy: IpPrivacyMode
    public var hasTurnServers: Bool
    public var limitsJSON: String?
    public var coverTraffic: CoverTrafficConfig?
    public var hostHeader: String?
    public var originHeader: String?
    public var proxy: ProxyConfig?
    public var allowProxyWithRtc: Bool
    public var allowCleartext: Bool
    public var revocations: RevocationStore?
    public var pinnedRoots: [String]
    public var rtcFactory: RtcFactory?
    public var allowsDirect: @Sendable (String, Fingerprint?) -> Bool
    public var autoReconnect: Bool
    public var maxReconnectDelaySeconds: Double
    var pinnedAnchorCerts: [SecCertificate]? = nil

    public init(
        wsUrl: String = "",
        endpoints: [RoomEndpoint] = [],
        config: NamespaceConfig,
        secret: RoomSecret,
        peerId: String? = nil,
        identity: HybridIdentity? = nil,
        ipPrivacy: IpPrivacyMode = .trustedDirect,
        hasTurnServers: Bool = false,
        limitsJSON: String? = nil,
        coverTraffic: CoverTrafficConfig? = nil,
        hostHeader: String? = nil,
        originHeader: String? = nil,
        proxy: ProxyConfig? = nil,
        allowProxyWithRtc: Bool = false,
        allowCleartext: Bool = false,
        revocations: RevocationStore? = nil,
        pinnedRoots: [String] = [],
        rtcFactory: RtcFactory? = nil,
        allowsDirect: @escaping @Sendable (String, Fingerprint?) -> Bool = { _, _ in false },
        autoReconnect: Bool = true,
        maxReconnectDelaySeconds: Double = 30.0
    ) {
        self.wsUrl = wsUrl
        self.endpoints = endpoints
        self.config = config
        self.secret = secret
        self.peerId = peerId
        self.identity = identity
        self.ipPrivacy = ipPrivacy
        self.hasTurnServers = hasTurnServers
        self.limitsJSON = limitsJSON
        self.coverTraffic = coverTraffic
        self.hostHeader = hostHeader
        self.originHeader = originHeader
        self.proxy = proxy
        self.allowProxyWithRtc = allowProxyWithRtc
        self.allowCleartext = allowCleartext
        self.revocations = revocations
        self.pinnedRoots = pinnedRoots
        self.rtcFactory = rtcFactory
        self.allowsDirect = allowsDirect
        self.autoReconnect = autoReconnect
        self.maxReconnectDelaySeconds = max(0.25, maxReconnectDelaySeconds)
    }

    func resolveEndpoints() throws -> [RoomEndpoint] {
        let resolved: [RoomEndpoint]
        if !endpoints.isEmpty {
            let multi = endpoints.count > 1
            resolved = endpoints.map { ep in
                RoomEndpoint(
                    wsUrl: ep.wsUrl,
                    hostHeader: multi ? ep.hostHeader : (ep.hostHeader ?? hostHeader),
                    originHeader: ep.originHeader ?? originHeader,
                    proxy: ep.proxy ?? proxy,
                    allowCleartext: ep.allowCleartext || allowCleartext
                )
            }
        } else {
            guard !wsUrl.isEmpty else {
                throw Ap2pError.invalidArgument("at least one room endpoint is required")
            }
            resolved = [
                RoomEndpoint(
                    wsUrl: wsUrl,
                    hostHeader: hostHeader,
                    originHeader: originHeader,
                    proxy: proxy,
                    allowCleartext: allowCleartext
                )
            ]
        }
        let anyProxy = resolved.contains { $0.proxy != nil }
        for ep in resolved {
            if ep.wsUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                throw Ap2pError.invalidArgument("room endpoint wsUrl must not be empty")
            }
            if let u = URL(string: ep.wsUrl), let h = u.host?.lowercased() {
                let norm = h.hasSuffix(".") ? String(h.dropLast()) : h
                if norm.hasSuffix(".onion") && ep.proxy == nil {
                    throw Ap2pError.invalidArgument(".onion room endpoint requires a proxy")
                }
            } else if ep.wsUrl.lowercased().contains(".onion") && ep.proxy == nil {
                throw Ap2pError.invalidArgument(".onion room endpoint requires a proxy")
            }
            if anyProxy && ep.proxy == nil {
                throw Ap2pError.invalidArgument("cannot mix proxied and direct room endpoints")
            }
        }
        return resolved
    }
}

/// Bounded event channel that drops data events (`message`/`binary`) when full,
/// emits `.eventsDropped(count:)`, and never drops state events.
final class BoundedRoomEventQueue: @unchecked Sendable {
    private let lock = NSLock()
    private var stateQueue: [RoomEvent] = []
    private var dataQueue: [RoomEvent] = []
    private var droppedCount = 0
    private var nextWaiterId: UInt64 = 0
    private var waiter: (id: UInt64, cont: CheckedContinuation<RoomEvent?, Never>)?
    private var finished = false
    private let maxData: Int

    init(maxData: Int = kMaxDataEvents) {
        self.maxData = maxData
    }

    func push(_ event: RoomEvent) {
        let isData: Bool
        switch event {
        case .message, .binary, .assemblyDropped, .identityRevoked: isData = true
        default: isData = false
        }
        var cont: CheckedContinuation<RoomEvent?, Never>?
        var toDeliver: RoomEvent?
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        if let w = waiter {
            waiter = nil
            cont = w.cont
            toDeliver = event
        } else if isData {
            if dataQueue.count >= maxData {
                droppedCount += 1
            } else {
                dataQueue.append(event)
            }
        } else {
            stateQueue.append(event)
        }
        lock.unlock()
        if let cont {
            cont.resume(returning: toDeliver)
        }
    }

    func finish() {
        var cont: CheckedContinuation<RoomEvent?, Never>?
        lock.lock()
        finished = true
        if let w = waiter {
            waiter = nil
            cont = w.cont
        }
        lock.unlock()
        cont?.resume(returning: nil)
    }

    func next() async -> RoomEvent? {
        let myId: UInt64 = lock.withLock {
            nextWaiterId &+= 1
            return nextWaiterId
        }
        return await withTaskCancellationHandler {
            await withCheckedContinuation { cont in
                lock.lock()
                if !stateQueue.isEmpty {
                    let ev = stateQueue.removeFirst()
                    lock.unlock()
                    cont.resume(returning: ev)
                    return
                }
                if droppedCount > 0 {
                    let c = droppedCount
                    droppedCount = 0
                    lock.unlock()
                    cont.resume(returning: .eventsDropped(count: c))
                    return
                }
                if !dataQueue.isEmpty {
                    let ev = dataQueue.removeFirst()
                    lock.unlock()
                    cont.resume(returning: ev)
                    return
                }
                if finished || Task.isCancelled {
                    lock.unlock()
                    cont.resume(returning: nil)
                    return
                }
                waiter = (myId, cont)
                lock.unlock()
            }
        } onCancel: {
            var toCancel: CheckedContinuation<RoomEvent?, Never>?
            lock.lock()
            if waiter?.id == myId {
                toCancel = waiter?.cont
                waiter = nil
            }
            lock.unlock()
            toCancel?.resume(returning: nil)
        }
    }

    func makeStream() -> AsyncStream<RoomEvent> {
        AsyncStream { [weak self] in
            guard let self else { return nil }
            return await self.next()
        }
    }
}

private final class EngineBox: @unchecked Sendable {
    let raw: FfiRoomEngine
    init(_ raw: FfiRoomEngine) { self.raw = raw }
    func dispose() { raw.dispose() }
}

private final class ConnectCoordinator: @unchecked Sendable {
    private let lock = NSLock()
    private let total: Int
    private var settled = 0
    private var opened = 0
    private var lastError: Error?
    private var finished = false
    private var continuation: CheckedContinuation<Void, Error>?
    private var settleWorkItem: DispatchWorkItem?

    init(total: Int, continuation: CheckedContinuation<Void, Error>) {
        self.total = total
        self.continuation = continuation
    }

    func recordOpen() {
        var cont: CheckedContinuation<Void, Error>?
        var shouldStartTimer = false
        lock.lock()
        opened += 1
        settled += 1
        if !finished {
            if settled == total {
                finished = true
                settleWorkItem?.cancel()
                settleWorkItem = nil
                cont = continuation
                continuation = nil
            } else if total > 1 && settleWorkItem == nil {
                shouldStartTimer = true
            }
        }
        lock.unlock()
        if shouldStartTimer {
            let item = DispatchWorkItem { [weak self] in
                self?.finishFromTimer()
            }
            lock.lock()
            if !finished && settleWorkItem == nil {
                settleWorkItem = item
                lock.unlock()
                DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(250), execute: item)
            } else {
                lock.unlock()
            }
        }
        cont?.resume()
    }

    func recordFailure(_ error: Error) {
        var cont: CheckedContinuation<Void, Error>?
        var errToThrow: Error?
        lock.lock()
        settled += 1
        lastError = error
        if !finished && settled == total {
            finished = true
            settleWorkItem?.cancel()
            settleWorkItem = nil
            cont = continuation
            continuation = nil
            if opened == 0 {
                errToThrow = lastError ?? Ap2pError.transport("all room endpoints failed")
            }
        }
        lock.unlock()
        if let cont {
            if let errToThrow {
                cont.resume(throwing: errToThrow)
            } else {
                cont.resume()
            }
        }
    }

    private func finishFromTimer() {
        var cont: CheckedContinuation<Void, Error>?
        lock.lock()
        if !finished && opened > 0 {
            finished = true
            settleWorkItem = nil
            cont = continuation
            continuation = nil
        }
        lock.unlock()
        cont?.resume()
    }
}

public actor Room: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public let roomId: String
    public let peerId: String
    public let pubsubTopic: String

    private let engineBox: EngineBox
    private var engine: FfiRoomEngine { engineBox.raw }
    private let config: NamespaceConfig
    private let revocations: RevocationStore?
    private var lastRevGen: UInt64 = 0
    private var cachedRevocationsJSON: String?
    private var openSockets: [Int: AsyncWsClient] = [:]
    private var socketOpenedAt: [Int: UInt64] = [:]
    private var connectingEndpoints: Set<Int> = []
    private var connectGens: [Int: UInt64] = [:]
    private var nextConnectGen: UInt64 = 1
    private var connectingTasks: [Int: Task<Void, Never>] = [:]
    private var readerTasks: [Int: Task<Void, Never>] = [:]
    private var reconnectTasks: [Int: Task<Void, Never>] = [:]
    private var reconnectAttempts: [Int: Int] = [:]
    private var fatalEndpoints: Set<Int> = []
    private var peerTransports: [String: PeerTransport] = [:]
    private var peerFingerprints: [String: Fingerprint] = [:]
    private var peerPcGens: [String: UInt64] = [:]
    private let resolvedEndpoints: [RoomEndpoint]
    private let pinnedAnchorCerts: [SecCertificate]?
    private let autoReconnect: Bool
    private let maxReconnectDelaySeconds: Double
    private var endpointRosters: [Int: [String]] = [:]
    private var pendingInitial: Int
    private let rtcFactory: RtcFactory?
    private let allowsDirect: @Sendable (String, Fingerprint?) -> Bool
    private let eventQueue: BoundedRoomEventQueue
    private let rtcInputCont: AsyncStream<String>.Continuation
    private var peers: [String: RtcPeerAdapter] = [:]
    private var closed = false
    private var wsClosedEmitted = false
    private var tickTask: Task<Void, Never>?
    private var rtcFeedTask: Task<Void, Never>?

    private init(
        roomId: String,
        peerId: String,
        pubsubTopic: String,
        engine: FfiRoomEngine,
        config: NamespaceConfig,
        revocations: RevocationStore?,
        endpoints: [RoomEndpoint],
        pinnedAnchorCerts: [SecCertificate]? = nil,
        autoReconnect: Bool,
        maxReconnectDelaySeconds: Double,
        rtcFactory: RtcFactory?,
        allowsDirect: @escaping @Sendable (String, Fingerprint?) -> Bool,
        eventQueue: BoundedRoomEventQueue,
        rtcInputCont: AsyncStream<String>.Continuation
    ) {
        self.roomId = roomId
        self.peerId = peerId
        self.pubsubTopic = pubsubTopic
        self.engineBox = EngineBox(engine)
        self.config = config
        self.revocations = revocations
        self.resolvedEndpoints = endpoints
        self.pinnedAnchorCerts = pinnedAnchorCerts
        self.autoReconnect = autoReconnect
        self.maxReconnectDelaySeconds = maxReconnectDelaySeconds
        self.pendingInitial = endpoints.count
        self.rtcFactory = rtcFactory
        self.allowsDirect = allowsDirect
        self.eventQueue = eventQueue
        self.rtcInputCont = rtcInputCont
    }

    deinit {
        if !closed {
            tickTask?.cancel()
            rtcFeedTask?.cancel()
            for (_, t) in readerTasks { t.cancel() }
            for (_, t) in reconnectTasks { t.cancel() }
            for (_, t) in connectingTasks { t.cancel() }
            rtcInputCont.finish()
            for (_, a) in peers { a.close() }
            for (_, ws) in openSockets { ws.sendClose() }
            engineBox.dispose()
            eventQueue.finish()
        }
    }

    public static func connect(_ options: RoomOptions) async throws -> (Room, AsyncStream<RoomEvent>) {
        let resolved = try options.resolveEndpoints()
        if resolved.contains(where: { $0.proxy != nil }) && options.ipPrivacy != .wsOnly && !options.allowProxyWithRtc {
            throw Ap2pError.invalidArgument("proxy requires ipPrivacy: .wsOnly unless allowProxyWithRtc: true")
        }
        let pid = options.peerId ?? ffiGeneratePeerId()
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        let engine: FfiRoomEngine
        let roomId: String
        let pubsubTopic: String
        let tickMs: UInt64
        let mergedLimitsJSON: String?
        if let ct = options.coverTraffic {
            var root: [String: Any] = [:]
            if let existingStr = options.limitsJSON,
               !existingStr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                guard let data = existingStr.data(using: .utf8),
                      let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                    throw Ap2pError.invalidArgument("limitsJSON must be a valid JSON object")
                }
                root = parsed
            }
            var existingCt = (root["cover_traffic"] as? [String: Any]) ?? [:]
            for (k, v) in ct.toDict() {
                existingCt[k] = v
            }
            if existingCt["enabled"] == nil {
                existingCt["enabled"] = true
            }
            root["cover_traffic"] = existingCt
            let outData: Data
            do {
                outData = try JSONSerialization.data(withJSONObject: root)
            } catch {
                throw Ap2pError.invalidArgument("failed to encode merged limitsJSON: \(error.localizedDescription)")
            }
            mergedLimitsJSON = String(decoding: outData, as: UTF8.self)
        } else {
            mergedLimitsJSON = options.limitsJSON
        }
        var initRevGen: UInt64 = 0
        do {
            engine = try FfiRoomEngine(
                cfg: options.config.raw,
                secret: options.secret.raw,
                selfPeerId: pid,
                identity: options.identity?.raw,
                ipPrivacy: options.ipPrivacy.rawValue,
                hasTurnServers: options.hasTurnServers,
                limitsJson: mergedLimitsJSON,
                nowMs: nowMs
            )
            do {
                roomId = try engine.roomId()
                pubsubTopic = try engine.pubsubTopic()
                tickMs = max(50, try engine.recommendedTickMs())
                if let rev = options.revocations {
                    for rootHex in options.pinnedRoots {
                        try rev.pinRoot(rootHex)
                    }
                    if let selfId = options.identity,
                       let selfFp = try? selfId.effectiveFingerprint() {
                        try? rev.observeRoot(selfFp.hex)
                    }
                    if let localDel = try options.identity?.delegationJSON(),
                       try rev.isCertRevokedJSON(config: options.config, certJSON: localDel) {
                        throw Ap2pError.invalidArgument("local delegated identity is revoked")
                    }
                    _ = try engine.importRevocationsStoreJson(nowMs: nowMs, store: rev.raw)
                    if options.identity != nil {
                        _ = try? engine.exportRevocationsInto(store: rev.raw)
                    }
                    initRevGen = try rev.generation()
                }
                for rootHex in options.pinnedRoots {
                    try engine.pinRoot(rootFpHex: rootHex)
                }
            } catch {
                engine.dispose()
                throw error
            }
        } catch {
            throw mapFfiError(error)
        }

        let eventQueue = BoundedRoomEventQueue()
        let stream = eventQueue.makeStream()
        var rtcCont: AsyncStream<String>.Continuation!
        let rtcStream = AsyncStream<String>(bufferingPolicy: .bufferingNewest(512)) { c in rtcCont = c }
        let room = Room(
            roomId: roomId,
            peerId: pid,
            pubsubTopic: pubsubTopic,
            engine: engine,
            config: options.config,
            revocations: options.revocations,
            endpoints: resolved,
            pinnedAnchorCerts: options.pinnedAnchorCerts,
            autoReconnect: options.autoReconnect,
            maxReconnectDelaySeconds: options.maxReconnectDelaySeconds,
            rtcFactory: options.rtcFactory,
            allowsDirect: options.allowsDirect,
            eventQueue: eventQueue,
            rtcInputCont: rtcCont
        )

        eventQueue.push(.connectionStatus(.connecting))
        do {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                let coord = ConnectCoordinator(total: resolved.count, continuation: cont)
                Task {
                    for (idx, ep) in resolved.enumerated() {
                        await room.launchInitialConnect(index: idx, ep: ep, roomId: roomId, peerId: pid, coord: coord)
                    }
                }
            }
        } catch {
            await room.close()
            throw error
        }

        await room.setInitialRevGen(initRevGen)
        await room.emitJoinedStatus()
        await room.startLoops(rtcStream: rtcStream, tickNs: tickMs * 1_000_000)
        return (room, stream)
    }

    private func emitWsClosedOnce(reason: String = "ws_closed") {
        if !closed && !wsClosedEmitted {
            wsClosedEmitted = true
            eventQueue.push(.connectionStatus(.closed(reason: reason)))
            eventQueue.push(.wsClosed)
        }
    }

    private func emitJoinedStatus() {
        guard !closed else { return }
        wsClosedEmitted = false
        eventQueue.push(.connectionStatus(.joined(activeEndpoints: openSockets.count, totalEndpoints: resolvedEndpoints.count)))
    }

    private func allocConnectGen(index: Int) -> UInt64 {
        let g = nextConnectGen
        nextConnectGen &+= 1
        if nextConnectGen == 0 { nextConnectGen = 1 }
        connectGens[index] = g
        return g
    }

    private func launchInitialConnect(
        index: Int,
        ep: RoomEndpoint,
        roomId: String,
        peerId: String,
        coord: ConnectCoordinator
    ) {
        let gen = allocConnectGen(index: index)
        connectingEndpoints.insert(index)
        let task = Task { [weak self] in
            guard let self else {
                coord.recordFailure(Ap2pError.transport("room closed"))
                return
            }
            do {
                let ws = try await AsyncWsClient.connect(
                    url: ep.wsUrl,
                    hostHeader: ep.hostHeader,
                    originHeader: ep.originHeader,
                    proxy: ep.proxy,
                    allowCleartext: ep.allowCleartext,
                    pinnedAnchorCerts: self.pinnedAnchorCerts
                )
                let joinData = try encodeJSONFragment(["t": "join", "room": roomId, "peer": peerId])
                let joinText = String(decoding: joinData, as: UTF8.self)
                let accepted = await self.registerEndpoint(index: index, gen: gen, ws: ws)
                if !accepted {
                    ws.sendClose()
                    coord.recordFailure(Ap2pError.transport("room closed"))
                    return
                }
                do {
                    try await ws.sendText(joinText)
                    let stillCurrent = await self.finishInitialJoin(index: index, gen: gen, ws: ws)
                    if !stillCurrent {
                        ws.sendClose()
                        coord.recordFailure(Ap2pError.transport("connect superseded"))
                        return
                    }
                    coord.recordOpen()
                    await self.startReader(index: index, ws: ws)
                } catch {
                    await self.unregisterFailedJoin(index: index, gen: gen, ws: ws)
                    ws.sendClose()
                    coord.recordFailure(error)
                }
            } catch {
                await self.recordEndpointFailure(index: index, gen: gen)
                coord.recordFailure(error)
            }
        }
        connectingTasks[index] = task
    }

    private func unregisterFailedJoin(index: Int, gen: UInt64, ws: AsyncWsClient) {
        if openSockets[index] === ws {
            openSockets.removeValue(forKey: index)
            socketOpenedAt.removeValue(forKey: index)
        }
        if connectGens[index] == gen {
            connectingEndpoints.remove(index)
            connectingTasks.removeValue(forKey: index)
        }
    }

    private func registerEndpoint(index: Int, gen: UInt64, ws: AsyncWsClient) -> Bool {
        pendingInitial = max(0, pendingInitial - 1)
        guard !closed, !fatalEndpoints.contains(index), connectGens[index] == gen, openSockets[index] == nil else {
            return false
        }
        openSockets[index] = ws
        socketOpenedAt[index] = DispatchTime.now().uptimeNanoseconds
        return true
    }

    private func finishInitialJoin(index: Int, gen: UInt64, ws: AsyncWsClient) -> Bool {
        if connectGens[index] == gen {
            connectingEndpoints.remove(index)
            connectingTasks.removeValue(forKey: index)
        }
        return !closed && !fatalEndpoints.contains(index) && openSockets[index] === ws
    }

    private func recordEndpointFailure(index: Int, gen: UInt64) {
        pendingInitial = max(0, pendingInitial - 1)
        guard connectGens[index] == gen else { return }
        connectingEndpoints.remove(index)
        connectingTasks.removeValue(forKey: index)
        if !closed && !fatalEndpoints.contains(index) && autoReconnect {
            scheduleReconnect(index: index)
        } else if !closed && openSockets.isEmpty && pendingInitial == 0 {
            if !autoReconnect {
                emitWsClosedOnce()
            }
        }
    }

    private func startReader(index: Int, ws: AsyncWsClient) {
        readerTasks[index]?.cancel()
        readerTasks[index] = Task { [weak self] in
            while !Task.isCancelled {
                guard let text = try? await ws.readTextMessage() else { break }
                guard let self else { break }
                await self.handleWsText(index: index, raw: text)
            }
            if !Task.isCancelled, let self {
                await self.handleEndpointClosed(index: index, ws: ws)
            }
        }
    }

    private func setInitialRevGen(_ gen: UInt64) {
        lastRevGen = gen
    }

    private func syncSharedRevocations() {
        guard !closed, let rev = revocations else { return }
        guard let gen = try? rev.generation(), gen != lastRevGen else { return }
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        guard let outStr = try? engine.syncFromRevocationsJson(nowMs: nowMs, store: rev.raw),
              let cmds = (try? JSONSerialization.jsonObject(with: Data(outStr.utf8))) as? [[String: Any]] else {
            return
        }
        lastRevGen = gen
        dispatchCommands(cmds)
    }

    private func handleRtcInputJSON(_ jsonStr: String) {
        guard !closed else { return }
        guard let data = jsonStr.data(using: .utf8),
              var obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return
        }
        if let genNum = obj.removeValue(forKey: "pc_gen") as? NSNumber {
            let pid = (obj["peer_id"] as? String) ?? (obj["from"] as? String)
            if let pid, peerPcGens[pid] != genNum.uint64Value {
                return
            }
            guard let cleanData = try? encodeJSONFragment(obj) else { return }
            feedInputJSON(String(decoding: cleanData, as: UTF8.self))
            return
        }
        feedInputJSON(jsonStr)
    }

    private func startLoops(rtcStream: AsyncStream<String>, tickNs: UInt64) {
        rtcFeedTask = Task { [weak self] in
            for await jsonStr in rtcStream {
                guard let self else { break }
                if await self.isClosed() { break }
                await self.handleRtcInputJSON(jsonStr)
            }
        }
        tickTask = Task.detached { [weak self] in
            var lastPingNs = DispatchTime.now().uptimeNanoseconds
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: tickNs)
                guard let self else { break }
                if await self.isClosed() { break }
                await self.syncSharedRevocations()
                await self.feedInput(["type": "timer_tick"])
                let nowNs = DispatchTime.now().uptimeNanoseconds
                if nowNs &- lastPingNs >= 20_000_000_000 {
                    lastPingNs = nowNs
                    await self.sendPings()
                }
            }
        }
    }

    private func sendPings() {
        var dead: [(Int, AsyncWsClient)] = []
        let nowNs = DispatchTime.now().uptimeNanoseconds
        for (idx, ws) in openSockets {
            if let opened = socketOpenedAt[idx], nowNs &- opened >= 10_000_000_000 {
                reconnectAttempts[idx] = 0
            }
            do {
                try ws.enqueueText("{\"t\":\"ping\"}")
            } catch {
                dead.append((idx, ws))
            }
        }
        for (idx, ws) in dead {
            handleEndpointClosed(index: idx, ws: ws)
        }
    }

    private func isClosed() -> Bool { closed }

    private static func isValidPeerId(_ s: String) -> Bool {
        guard s.utf8.count == 32 else { return false }
        for b in s.utf8 {
            if !((b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x66)) {
                return false
            }
        }
        return true
    }

    private func unionRoster() -> [String] {
        let keys = endpointRosters.keys.sorted()
        let maxLen = endpointRosters.values.map(\.count).max() ?? 0
        var seen = Set<String>([peerId])
        var out: [String] = []
        for pos in 0..<maxLen {
            for idx in keys {
                guard let list = endpointRosters[idx], pos < list.count else { continue }
                let p = list[pos]
                if Self.isValidPeerId(p), seen.insert(p).inserted {
                    out.append(p)
                    if out.count >= kMaxRosterPeers { return out }
                }
            }
        }
        return out
    }

    private static let fatalRelayErrorCodes: Set<String> = [
        "room-full", "too-many-rooms", "origin-not-allowed",
        "invalid-room", "invalid-peer", "app-suspended",
    ]

    private func handleEndpointClosed(index: Int, ws: AsyncWsClient? = nil) {
        guard !closed else { return }
        if let ws, openSockets[index] !== ws {
            return
        }
        readerTasks.removeValue(forKey: index)?.cancel()
        let oldWs = openSockets.removeValue(forKey: index)
        socketOpenedAt.removeValue(forKey: index)
        oldWs?.sendClose()
        if endpointRosters.removeValue(forKey: index) != nil {
            feedInput(["type": "roster_update", "peers": unionRoster()])
        }
        if autoReconnect && !fatalEndpoints.contains(index) {
            scheduleReconnect(index: index)
        } else if openSockets.isEmpty && pendingInitial == 0 && reconnectTasks.isEmpty && connectingEndpoints.isEmpty {
            let reason = fatalEndpoints.isEmpty ? "ws_closed" : "relay_rejected"
            emitWsClosedOnce(reason: reason)
        }
    }

    private func scheduleReconnect(index: Int) {
        guard !closed, autoReconnect, !fatalEndpoints.contains(index),
              resolvedEndpoints.indices.contains(index),
              openSockets[index] == nil,
              !connectingEndpoints.contains(index),
              reconnectTasks[index] == nil else { return }
        let attempt = (reconnectAttempts[index] ?? 0) + 1
        reconnectAttempts[index] = attempt
        if openSockets.isEmpty {
            eventQueue.push(.connectionStatus(.reconnecting(attempt: attempt)))
        }
        let base = min(maxReconnectDelaySeconds, 0.5 * pow(2.0, Double(max(0, attempt - 1))))
        let jitter = 0.75 + 0.5 * Double.random(in: 0...1)
        let delayNs = UInt64(max(100_000_000.0, base * jitter * 1_000_000_000.0))
        let ep = resolvedEndpoints[index]
        let rid = roomId
        let pid = peerId
        let gen = allocConnectGen(index: index)
        reconnectTasks[index] = Task { [weak self] in
            try? await Task.sleep(nanoseconds: delayNs)
            guard !Task.isCancelled, let self else { return }
            await self.attemptReconnectEndpoint(index: index, gen: gen, ep: ep, roomId: rid, peerId: pid)
        }
    }

    private func launchConnectEndpoint(index: Int, ep: RoomEndpoint, roomId: String, peerId: String) {
        guard !closed, !fatalEndpoints.contains(index), openSockets[index] == nil, !connectingEndpoints.contains(index) else { return }
        connectingEndpoints.insert(index)
        let gen = allocConnectGen(index: index)
        let t = Task { [weak self] in
            guard let self else { return }
            await self.runConnectEndpoint(index: index, gen: gen, ep: ep, roomId: roomId, peerId: peerId)
        }
        connectingTasks[index] = t
    }

    private func attemptReconnectEndpoint(index: Int, gen: UInt64, ep: RoomEndpoint, roomId: String, peerId: String) async {
        guard !Task.isCancelled, connectGens[index] == gen else { return }
        let moved = reconnectTasks.removeValue(forKey: index)
        guard !closed, !fatalEndpoints.contains(index), openSockets[index] == nil, !connectingEndpoints.contains(index) else {
            return
        }
        if let moved {
            connectingTasks[index] = moved
        }
        connectingEndpoints.insert(index)
        await runConnectEndpoint(index: index, gen: gen, ep: ep, roomId: roomId, peerId: peerId)
    }

    private func runConnectEndpoint(index: Int, gen: UInt64, ep: RoomEndpoint, roomId: String, peerId: String) async {
        var createdWs: AsyncWsClient?
        do {
            let ws = try await AsyncWsClient.connect(
                url: ep.wsUrl,
                hostHeader: ep.hostHeader,
                originHeader: ep.originHeader,
                proxy: ep.proxy,
                allowCleartext: ep.allowCleartext,
                pinnedAnchorCerts: pinnedAnchorCerts
            )
            createdWs = ws
            let joinData = try encodeJSONFragment(["t": "join", "room": roomId, "peer": peerId])
            let joinText = String(decoding: joinData, as: UTF8.self)
            guard !closed, !fatalEndpoints.contains(index), connectGens[index] == gen, openSockets[index] == nil else {
                if connectGens[index] == gen {
                    connectingEndpoints.remove(index)
                    connectingTasks.removeValue(forKey: index)
                }
                ws.sendClose()
                return
            }
            openSockets[index] = ws
            socketOpenedAt[index] = DispatchTime.now().uptimeNanoseconds
            try await ws.sendText(joinText)
            guard !closed, !fatalEndpoints.contains(index), connectGens[index] == gen, openSockets[index] === ws else {
                if openSockets[index] === ws {
                    openSockets.removeValue(forKey: index)
                    socketOpenedAt.removeValue(forKey: index)
                }
                if connectGens[index] == gen {
                    connectingEndpoints.remove(index)
                    connectingTasks.removeValue(forKey: index)
                }
                ws.sendClose()
                return
            }
            connectingEndpoints.remove(index)
            connectingTasks.removeValue(forKey: index)
            emitJoinedStatus()
            startReader(index: index, ws: ws)
        } catch {
            if let w = createdWs {
                if openSockets[index] === w {
                    openSockets.removeValue(forKey: index)
                    socketOpenedAt.removeValue(forKey: index)
                }
                w.sendClose()
            }
            guard connectGens[index] == gen else { return }
            connectingEndpoints.remove(index)
            connectingTasks.removeValue(forKey: index)
            if !closed && autoReconnect && !fatalEndpoints.contains(index) && openSockets[index] == nil {
                scheduleReconnect(index: index)
            }
        }
    }

    /// Re-checks live sockets, cancels backoff and any in-flight connect attempts so
    /// dropped/stalled endpoints reconnect immediately, and clears fatal pause flags.
    public func wake() async {
        guard !closed else { return }
        let wasFatal = fatalEndpoints
        fatalEndpoints.removeAll()
        var hadFatalRoster = false
        for idx in wasFatal {
            if endpointRosters.removeValue(forKey: idx) != nil {
                hadFatalRoster = true
            }
            if let s = openSockets.removeValue(forKey: idx) {
                socketOpenedAt.removeValue(forKey: idx)
                readerTasks.removeValue(forKey: idx)?.cancel()
                s.sendClose()
            }
        }
        if hadFatalRoster {
            feedInput(["type": "roster_update", "peers": unionRoster()])
        }
        sendPings()
        for (idx, ep) in resolvedEndpoints.enumerated() where openSockets[idx] == nil {
            reconnectTasks.removeValue(forKey: idx)?.cancel()
            connectingTasks.removeValue(forKey: idx)?.cancel()
            connectingEndpoints.remove(idx)
            _ = allocConnectGen(index: idx)
            reconnectAttempts[idx] = 0
            launchConnectEndpoint(index: idx, ep: ep, roomId: roomId, peerId: peerId)
        }
    }

    private func handleWsText(index: Int, raw: String) {
        guard !closed,
              let obj = (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [String: Any],
              let t = obj["t"] as? String else { return }
        switch t {
        case "error":
            let code = (obj["code"] as? String) ?? "unknown"
            let msg = obj["message"] as? String
            if Self.fatalRelayErrorCodes.contains(code) {
                fatalEndpoints.insert(index)
                reconnectTasks.removeValue(forKey: index)?.cancel()
            } else {
                reconnectAttempts[index] = max(1, (reconnectAttempts[index] ?? 0) + 1)
            }
            eventQueue.push(.relayError(code: code, message: msg, endpointIndex: index))
        case "peers":
            reconnectAttempts[index] = 0
            let ps = (obj["peers"] as? [String]) ?? []
            endpointRosters[index] = Array(ps.filter { $0 != peerId && Self.isValidPeerId($0) }.prefix(kMaxRosterPeers))
            feedInput(["type": "roster_update", "peers": unionRoster()])
        case "peer-joined":
            if let p = obj["peer"] as? String, p != peerId, Self.isValidPeerId(p) {
                var list = endpointRosters[index] ?? []
                if !list.contains(p), list.count < kMaxRosterPeers {
                    list.append(p)
                }
                endpointRosters[index] = list
                feedInput(["type": "roster_update", "peers": unionRoster()])
            }
        case "peer-left":
            if let p = obj["peer"] as? String {
                var list = endpointRosters[index] ?? []
                list.removeAll { $0 == p }
                endpointRosters[index] = list
                feedInput(["type": "roster_update", "peers": unionRoster()])
            }
        case "signal":
            guard let from = obj["from"] as? String, let pl = obj["payload"] else { return }
            let plStr: String
            if let s = pl as? String {
                plStr = s
            } else if let d = try? encodeJSONFragment(pl) {
                plStr = String(decoding: d, as: UTF8.self)
            } else {
                return
            }
            feedInput(["type": "ws_signal", "from": from, "payload": plStr])
        default:
            break
        }
    }

    public func feedInput(_ dict: [String: Any]) {
        guard !closed else { return }
        guard let inData = try? encodeJSONFragment(dict) else { return }
        feedInputJSON(String(decoding: inData, as: UTF8.self))
    }

    private func feedInputChecked(_ dict: [String: Any]) throws {
        guard !closed else { throw Ap2pError.transport("room closed") }
        let inData = try encodeJSONFragment(dict)
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        let outStr: String
        do {
            outStr = try engine.handleInputJson(nowMs: nowMs, inputJson: String(decoding: inData, as: UTF8.self))
        } catch {
            throw mapFfiError(error)
        }
        if let cmds = (try? JSONSerialization.jsonObject(with: Data(outStr.utf8))) as? [[String: Any]] {
            dispatchCommands(cmds)
        }
    }

    private func refreshPeerTransport(_ remote: String) {
        guard !closed else { return }
        guard let raw = (try? engine.peerTransport(peerId: remote)) ?? nil,
              let t = PeerTransport(rawValue: raw) else {
            peerTransports.removeValue(forKey: remote)
            return
        }
        if peerTransports[remote] != t {
            peerTransports[remote] = t
            eventQueue.push(.peerTransportChanged(peerId: remote, transport: t))
        }
    }

    public func feedInputJSON(_ inputJSON: String) {
        guard !closed else { return }
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        guard let outStr = try? engine.handleInputJson(nowMs: nowMs, inputJson: inputJSON),
              let cmds = (try? JSONSerialization.jsonObject(with: Data(outStr.utf8))) as? [[String: Any]] else {
            return
        }
        dispatchCommands(cmds)
        if let parsed = (try? JSONSerialization.jsonObject(with: Data(inputJSON.utf8))) as? [String: Any],
           let ty = parsed["type"] as? String,
           (ty == "dc_open" || ty == "dc_closed"),
           let pid = parsed["peer_id"] as? String {
            refreshPeerTransport(pid)
        }
    }

    private func dispatchCommands(_ cmds: [[String: Any]]) {
        var trustUpdates: [(String, Bool)] = []
        var deferredRtcCalls: [@Sendable () -> Void] = []

        for cmd in cmds {
            guard let type = cmd["type"] as? String else { continue }
            switch type {
            case "send_ws_signal":
                guard let to = cmd["to"] as? String, let payloadStr = cmd["payload"] as? String else { continue }
                let payloadVal: Any = (try? JSONSerialization.jsonObject(with: Data(payloadStr.utf8), options: [.fragmentsAllowed])) ?? payloadStr
                if let d = try? encodeJSONFragment(["t": "signal", "to": to, "payload": payloadVal]) {
                    let frameStr = String(decoding: d, as: UTF8.self)
                    for (idx, ws) in openSockets {
                        do {
                            try ws.enqueueText(frameStr)
                        } catch {
                            handleEndpointClosed(index: idx, ws: ws)
                        }
                    }
                }
            case "send_dc_text":
                if let to = cmd["to"] as? String, let text = cmd["text"] as? String, let a = peers[to] {
                    deferredRtcCalls.append { a.sendText(text) }
                }
            case "send_dc_binary":
                if let to = cmd["to"] as? String, let b64 = cmd["data_b64"] as? String,
                   let data = Data(base64Encoded: b64), let a = peers[to] {
                    deferredRtcCalls.append { a.sendBinary(data) }
                }
            case "create_peer_connection":
                guard let factory = rtcFactory,
                      let remote = cmd["peer_id"] as? String,
                      let label = cmd["channel_label"] as? String else { continue }
                if let old = peers.removeValue(forKey: remote) {
                    deferredRtcCalls.append { old.close() }
                }
                let pcGen = (peerPcGens[remote] ?? 0) &+ 1
                peerPcGens[remote] = pcGen
                let relayOnly = (cmd["relay_only"] as? Bool) ?? true
                let iceRestart = (cmd["ice_restart"] as? Bool) ?? false
                let rtcCont = self.rtcInputCont
                let enqueueRtc: @Sendable ([String: Any]) -> Void = { dict in
                    var tagged = dict
                    tagged["pc_gen"] = pcGen
                    if let data = try? encodeJSONFragment(tagged) {
                        rtcCont.yield(String(decoding: data, as: UTF8.self))
                    }
                }
                let callbacks = RtcCallbacks(
                    onLocalOffer: { sdp in
                        enqueueRtc(["type": "local_offer", "peer_id": remote, "sdp": sdp])
                    },
                    onLocalAnswer: { sdp in
                        enqueueRtc(["type": "local_answer", "peer_id": remote, "sdp": sdp])
                    },
                    onLocalIceCandidate: { cand in
                        var d: [String: Any] = ["type": "local_ice_candidate", "peer_id": remote]
                        if let cand {
                            d["candidate"] = cand.candidate
                            if let mid = cand.sdpMid { d["sdp_mid"] = mid }
                            if let idx = cand.sdpMLineIndex { d["sdp_mline_index"] = idx }
                        } else {
                            d["candidate"] = NSNull()
                        }
                        enqueueRtc(d)
                    },
                    onDcOpen: {
                        enqueueRtc(["type": "dc_open", "peer_id": remote])
                    },
                    onDcClosed: {
                        enqueueRtc(["type": "dc_closed", "peer_id": remote])
                    },
                    onDcText: { text in
                        enqueueRtc(["type": "dc_text", "from": remote, "text": text])
                    },
                    onDcBinary: { data in
                        enqueueRtc(["type": "dc_binary", "from": remote, "data_b64": data.base64EncodedString()])
                    }
                )
                let adapter = factory(remote, label, relayOnly, iceRestart, callbacks)
                peers[remote] = adapter
            case "create_offer":
                if let remote = cmd["peer_id"] as? String, let a = peers[remote] {
                    deferredRtcCalls.append { a.createOffer() }
                }
            case "create_answer":
                if let remote = cmd["peer_id"] as? String, let sdp = cmd["remote_sdp"] as? String, let a = peers[remote] {
                    deferredRtcCalls.append { a.createAnswer(remoteSdp: sdp) }
                }
            case "set_remote_answer":
                if let remote = cmd["peer_id"] as? String, let sdp = cmd["remote_sdp"] as? String, let a = peers[remote] {
                    deferredRtcCalls.append { a.setRemoteAnswer(remoteSdp: sdp) }
                }
            case "add_ice_candidate":
                if let remote = cmd["peer_id"] as? String, let a = peers[remote] {
                    let candStr = cmd["candidate"] as? String
                    let mid = cmd["sdp_mid"] as? String
                    let idx = (cmd["sdp_mline_index"] as? NSNumber)?.uint32Value
                    let payload = candStr.map { IceCandidatePayload(candidate: $0, sdpMid: mid, sdpMLineIndex: idx) }
                    deferredRtcCalls.append { a.addIceCandidate(payload) }
                }
            case "close_peer_connection":
                if let remote = cmd["peer_id"] as? String {
                    peerPcGens[remote] = (peerPcGens[remote] ?? 0) &+ 1
                    if let a = peers.removeValue(forKey: remote) {
                        deferredRtcCalls.append { a.close() }
                    }
                    refreshPeerTransport(remote)
                }
            case "emit_peer_verified":
                guard let remote = cmd["peer_id"] as? String else { continue }
                var fp: Fingerprint?
                if let idObj = cmd["identity"] as? [String: Any],
                   let hex = idObj["hex"] as? String,
                   let emoji = idObj["emoji"] as? String {
                    fp = Fingerprint(hex: hex, emoji: emoji)
                    peerFingerprints[remote] = fp
                }
                var delInfo: PeerDelegationInfo?
                if let delObj = cmd["delegation"] as? [String: Any],
                   let delData = try? JSONSerialization.data(withJSONObject: delObj) {
                    delInfo = try? JSONDecoder().decode(PeerDelegationInfo.self, from: delData)
                }
                var pks: PeerPublicKeys?
                if let pkStr = (try? engine.peerPublicKeysJson(peerId: remote)) ?? nil,
                   let pkData = pkStr.data(using: .utf8) {
                    pks = try? JSONDecoder().decode(PeerPublicKeys.self, from: pkData)
                }
                if let rev = revocations, fp != nil {
                    _ = try? engine.exportRevocationsInto(store: rev.raw)
                }
                eventQueue.push(.peerVerified(peerId: remote, identity: fp, publicKeys: pks, delegation: delInfo))
                refreshPeerTransport(remote)
                trustUpdates.append((remote, allowsDirect(remote, fp)))
            case "emit_identity_revoked":
                if let rev = revocations {
                    _ = try? engine.exportRevocationsInto(store: rev.raw)
                }
                if let tombObj = cmd["tombstone"] as? [String: Any],
                   let tombData = try? JSONSerialization.data(withJSONObject: tombObj) {
                    let tombStr = String(decoding: tombData, as: UTF8.self)
                    if let rootObj = cmd["root"] as? [String: Any],
                       let hex = rootObj["hex"] as? String,
                       let emoji = rootObj["emoji"] as? String {
                        eventQueue.push(.identityRevoked(root: Fingerprint(hex: hex, emoji: emoji), tombstoneJSON: tombStr))
                    }
                }
            case "emit_self_delegation_invalid":
                let reason = (cmd["reason"] as? String) ?? "invalid"
                eventQueue.push(.selfDelegationInvalid(reason: reason))
            case "emit_peer_left":
                if let remote = cmd["peer_id"] as? String {
                    peerPcGens[remote] = (peerPcGens[remote] ?? 0) &+ 1
                    peerTransports.removeValue(forKey: remote)
                    peerFingerprints.removeValue(forKey: remote)
                    eventQueue.push(.peerLeft(peerId: remote))
                }
            case "emit_message":
                if let from = cmd["from"] as? String, let pl = cmd["payload"] {
                    let s: String
                    if let d = try? encodeJSONFragment(pl) {
                        s = String(decoding: d, as: UTF8.self)
                    } else {
                        continue
                    }
                    eventQueue.push(.message(from: from, payloadJSON: s))
                }
            case "emit_binary":
                if let from = cmd["from"] as? String, let b64 = cmd["data_b64"] as? String, let data = Data(base64Encoded: b64) {
                    eventQueue.push(.binary(from: from, data: data))
                }
            case "emit_assembly_dropped":
                if let from = cmd["from"] as? String, let id = cmd["id"] as? String, let reason = cmd["reason"] as? String {
                    eventQueue.push(.assemblyDropped(from: from, id: id, reason: reason))
                }
            case "emit_direct_policy_changed":
                if let remote = cmd["peer_id"] as? String, let allow = cmd["allow_direct"] as? Bool {
                    eventQueue.push(.directPolicyChanged(peerId: remote, allowDirect: allow))
                    refreshPeerTransport(remote)
                }
            case "emit_media_epoch_changed":
                if let remote = cmd["peer_id"] as? String,
                   let ep = cmd["epoch"] as? String,
                   let gen = (cmd["gen"] as? NSNumber)?.uint64Value {
                    let pp = (cmd["purge_prior"] as? Bool) ?? false
                    eventQueue.push(.mediaEpochChanged(peerId: remote, epoch: ep, gen: gen, purgePrior: pp))
                }
            case "emit_media_signal":
                if let from = cmd["from"] as? String, let payload = cmd["payload"] {
                    if let data = try? encodeJSONFragment(payload),
                       let s = String(data: data, encoding: .utf8) {
                        eventQueue.push(.mediaSignal(from: from, payloadJSON: s))
                    }
                }
            default:
                break
            }
        }
        // Dispatch peer-connection calls after leaving state mutation loop.
        for call in deferredRtcCalls {
            call()
        }
        for (target, trusted) in trustUpdates {
            feedInput(["type": "set_peer_direct_trust", "peer_id": target, "trusted": trusted])
        }
    }

    public func selfDelegationUsable() -> Bool {
        guard !closed else { return false }
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        return (try? engine.selfDelegationUsable(nowMs: nowMs)) ?? false
    }

    public func sendJson(_ payload: Any) throws {
        if !selfDelegationUsable() {
            feedInput(["type": "send_json", "payload": payload])
            throw Ap2pError.custody("local delegated identity expired or revoked")
        }
        feedInput(["type": "send_json", "payload": payload])
    }

    public func sendBinary(_ data: Data) throws {
        if !selfDelegationUsable() {
            feedInput(["type": "send_binary", "data_b64": data.base64EncodedString()])
            throw Ap2pError.custody("local delegated identity expired or revoked")
        }
        feedInput(["type": "send_binary", "data_b64": data.base64EncodedString()])
    }

    private func flushPendingEngineCommands() {
        guard !closed,
              let pendingStr = try? engine.drainPendingCommandsJson(),
              let cmds = (try? JSONSerialization.jsonObject(with: Data(pendingStr.utf8))) as? [[String: Any]],
              !cmds.isEmpty else { return }
        dispatchCommands(cmds)
    }

    /// Sends a JSON payload exclusively to one verified peer using a dedicated pairwise Sender Key (`dskey`).
    /// Throws `Ap2pError.peerNotFound` if the peer is absent, departed, or unverified.
    public func sendJson(_ payload: Any, to peerId: String) throws {
        guard !closed else { throw Ap2pError.transport("room closed") }
        let encoded = try encodeJSONFragment(payload)
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        do {
            let outStr = try engine.sendJsonToJson(
                nowMs: nowMs,
                to: peerId,
                payloadJson: String(decoding: encoded, as: UTF8.self)
            )
            if let cmds = (try? JSONSerialization.jsonObject(with: Data(outStr.utf8))) as? [[String: Any]] {
                dispatchCommands(cmds)
            }
        } catch let fe as FfiError {
            flushPendingEngineCommands()
            if case .InvalidArgument(let msg) = fe, msg.contains("delegated") {
                throw Ap2pError.custody(msg)
            }
            throw mapFfiError(fe)
        } catch {
            flushPendingEngineCommands()
            throw mapFfiError(error)
        }
    }

    /// Sends raw binary bytes exclusively to one verified peer using a dedicated pairwise Sender Key (`dskey` / `0x03`).
    /// Throws `Ap2pError.peerNotFound` if the peer is absent, departed, or unverified.
    public func sendBinary(_ data: Data, to peerId: String) throws {
        guard !closed else { throw Ap2pError.transport("room closed") }
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        do {
            let outStr = try engine.sendBinaryToJson(nowMs: nowMs, to: peerId, data: data)
            if let cmds = (try? JSONSerialization.jsonObject(with: Data(outStr.utf8))) as? [[String: Any]] {
                dispatchCommands(cmds)
            }
        } catch let fe as FfiError {
            flushPendingEngineCommands()
            if case .InvalidArgument(let msg) = fe, msg.contains("delegated") {
                throw Ap2pError.custody(msg)
            }
            throw mapFfiError(fe)
        } catch {
            flushPendingEngineCommands()
            throw mapFfiError(error)
        }
    }

    /// Starts a live resumable, Merkle-verified `AP2F` blob transfer to one verified peer.
    public func sendBlob(_ plaintext: Data, to peerId: String, chunkSize: UInt32 = kDefaultBlobChunkSize) throws -> BlobSender {
        let sender = try BlobSender(targetPeer: peerId, plaintext: plaintext, chunkSize: chunkSize)
        try sendBinary(sender.offerFrame(), to: peerId)
        return sender
    }

    public func peerPublicKeys(peerId: String) -> PeerPublicKeys? {
        guard !closed,
              let s = (try? engine.peerPublicKeysJson(peerId: peerId)) ?? nil,
              let data = s.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(PeerPublicKeys.self, from: data)
    }

    public func peerIdentity(peerId: String) -> PeerIdentityInfo? {
        guard !closed,
              let fp = peerFingerprints[peerId],
              let pks = peerPublicKeys(peerId: peerId) else { return nil }
        return PeerIdentityInfo(fingerprint: fp, publicKeys: pks, delegation: peerDelegation(peerId: peerId))
    }

    public func peerTransport(peerId: String) -> PeerTransport? {
        guard !closed,
              let raw = (try? engine.peerTransport(peerId: peerId)) ?? nil else { return nil }
        return PeerTransport(rawValue: raw)
    }

    public func setPeerDirectTrust(peerId: String, trusted: Bool) {
        feedInput(["type": "set_peer_direct_trust", "peer_id": peerId, "trusted": trusted])
    }

    public func sendRevocationJSON(_ tombstoneJSON: String) throws {
        guard let tombObj = try? JSONSerialization.jsonObject(with: Data(tombstoneJSON.utf8)) else {
            throw Ap2pError.invalidArgument("invalid tombstone json")
        }
        try feedInputChecked(["type": "send_revocation", "tombstone": tombObj])
    }

    public func ingestRevocationJSON(_ tombstoneJSON: String) throws {
        guard let tombObj = try? JSONSerialization.jsonObject(with: Data(tombstoneJSON.utf8)) else {
            throw Ap2pError.invalidArgument("invalid tombstone json")
        }
        try feedInputChecked(["type": "ingest_revocation", "tombstone": tombObj])
    }

    public func pinRoot(_ rootFpHex: String) throws {
        guard !closed else { throw Ap2pError.transport("room closed") }
        do {
            try engine.pinRoot(rootFpHex: rootFpHex)
        } catch {
            throw mapFfiError(error)
        }
        if let rev = revocations {
            _ = try? rev.pinRoot(rootFpHex)
        }
    }

    public func peerDelegation(peerId: String) -> PeerDelegationInfo? {
        guard let s = try? engine.peerDelegationJson(peerId: peerId) else { return nil }
        return try? JSONDecoder().decode(PeerDelegationInfo.self, from: Data(s.utf8))
    }

    public func revocationsJSON() throws -> String {
        if closed {
            if let cached = cachedRevocationsJSON {
                return cached
            }
            throw Ap2pError.transport("room closed")
        }
        do {
            return try engine.revocationsJson()
        } catch {
            throw mapFfiError(error)
        }
    }

    public func verifiedPeers() -> [String] {
        guard let s = try? engine.verifiedPeersJson(),
              let arr = (try? JSONSerialization.jsonObject(with: Data(s.utf8))) as? [String] else {
            return []
        }
        return arr
    }

    public func peerAllowDirect(peerId: String) -> Bool {
        (try? engine.peerAllowDirect(peerId: peerId)) ?? false
    }

    public func enableMedia(_ enabled: Bool = true) throws {
        guard !closed else { throw Ap2pError.transport("room closed") }
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        do {
            let raw = try engine.enableMedia(nowMs: nowMs, enabled: enabled)
            if let cmds = try JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [[String: Any]] {
                dispatchCommands(cmds)
            }
        } catch { throw mapFfiError(error) }
    }

    public func sendMediaSignal(to: String, payloadJSON: String) throws {
        guard !closed else { throw Ap2pError.transport("room closed") }
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        do {
            let raw = try engine.sendMediaSignalJson(nowMs: nowMs, to: to, payloadJson: payloadJSON)
            if let cmds = try JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [[String: Any]] {
                dispatchCommands(cmds)
            }
        } catch { throw mapFfiError(error) }
    }

    public func mediaEnabled() -> Bool {
        (try? engine.mediaEnabled()) ?? false
    }

    public func rotateMediaEpoch() throws {
        guard !closed else { throw Ap2pError.transport("room closed") }
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        do {
            let raw = try engine.rotateMediaEpochJson(nowMs: nowMs)
            if let cmds = try JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [[String: Any]] {
                dispatchCommands(cmds)
            }
        } catch { throw mapFfiError(error) }
    }

    public func outboundMediaKey() throws -> MediaEpochKey {
        guard !closed else { throw Ap2pError.transport("room closed") }
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        do { return MediaEpochKey(try engine.outboundMediaKey(nowMs: nowMs)) }
        catch { throw mapFfiError(error) }
    }

    public func inboundMediaKey(peerId: String) -> MediaEpochKey? {
        guard !closed else { return nil }
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        return (try? engine.inboundMediaKey(peerId: peerId, nowMs: nowMs)).map { MediaEpochKey($0) }
    }

    public func peerMediaRtcPolicy(peerId: String) -> MediaRtcPolicy {
        guard !closed else { return MediaRtcPolicy(allowed: false, relayOnly: true) }
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        guard let p = try? engine.peerMediaRtcPolicy(peerId: peerId, nowMs: nowMs) else {
            return MediaRtcPolicy(allowed: false, relayOnly: true)
        }
        return MediaRtcPolicy(allowed: p.allowed, relayOnly: p.relayOnly)
    }

    public func peerSafetyNumber(peerId: String) -> [String]? {
        guard !closed else { return nil }
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        return (try? engine.peerSafetyNumber(peerId: peerId, nowMs: nowMs)) ?? nil
    }

    public func mediaSafetyNumber() -> [String]? {
        guard !closed else { return nil }
        let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
        return (try? engine.mediaSafetyNumber(nowMs: nowMs)) ?? nil
    }

    public func close() {
        guard !closed else { return }
        closed = true
        tickTask?.cancel()
        rtcInputCont.finish()
        rtcFeedTask?.cancel()
        for (_, t) in readerTasks { t.cancel() }
        readerTasks.removeAll()
        for (_, t) in reconnectTasks { t.cancel() }
        reconnectTasks.removeAll()
        for (_, t) in connectingTasks { t.cancel() }
        connectingTasks.removeAll()
        connectingEndpoints.removeAll()
        for (_, a) in peers { a.close() }
        peers.removeAll()
        peerPcGens.removeAll()
        for (_, ws) in openSockets {
            try? ws.enqueueText("{\"t\":\"leave\"}")
            ws.sendClose()
        }
        openSockets.removeAll()
        endpointRosters.removeAll()
        peerTransports.removeAll()
        peerFingerprints.removeAll()
        cachedRevocationsJSON = try? engine.revocationsJson()
        engine.dispose()
        eventQueue.push(.connectionStatus(.closed(reason: "closed")))
        eventQueue.finish()
    }

    public nonisolated var description: String { "<redacted>" }
    public nonisolated var debugDescription: String { "<redacted>" }
    public nonisolated var customMirror: Mirror { Mirror(self, children: []) }
}

/// Deterministic in-memory RTC hub for unit testing `trusted_direct` isolation & promotion.
public final class LoopbackRtcRegistry: @unchecked Sendable {
    private let lock = NSLock()
    private var endpoints: [String: RtcCallbacks] = [:]
    private var recorded: [String: Bool] = [:]

    public init() {}

    public func factory(for selfPeerId: String) -> RtcFactory {
        return { [weak self] remote, _, relayOnly, _, callbacks in
            guard let self else { return DummyAdapter() }
            self.lock.lock()
            self.endpoints["\(selfPeerId)->\(remote)"] = callbacks
            self.recorded["\(selfPeerId)->\(remote)"] = relayOnly
            self.lock.unlock()
            return DummyAdapter()
        }
    }

    public func recordedRelayOnly(owner: String, remote: String) -> Bool? {
        lock.lock(); defer { lock.unlock() }
        return recorded["\(owner)->\(remote)"]
    }

    private final class DummyAdapter: RtcPeerAdapter, @unchecked Sendable {
        func createOffer() {}
        func createAnswer(remoteSdp: String) {}
        func setRemoteAnswer(remoteSdp: String) {}
        func addIceCandidate(_ candidate: IceCandidatePayload?) {}
        func sendText(_ text: String) {}
        func sendBinary(_ data: Data) {}
        func close() {}
    }
}
