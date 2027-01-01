import Foundation
import Ap2pFfi

/// Short-lived mailbox bearer token with expiry metadata.
public struct MailboxToken: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    public let token: String
    public let expiresAt: Date
    public let room: String?

    public init(token: String, expiresAt: Date, room: String? = nil) {
        self.token = token
        self.expiresAt = expiresAt
        self.room = room
    }

    public var description: String { "MailboxToken(<redacted>)" }
    public var debugDescription: String { description }
}

/// Supplies and caches bearer tokens for mailbox endpoints.
///
/// Share one provider instance across multiple `MailboxClient` rooms on the same
/// app host so concurrent room opens coalesce into a single mint request instead
/// of tripping per-IP mint rate limits.
public protocol MailboxTokenProvider: Sendable {
    func token(forEndpoint baseUrl: String, room: String?) async throws -> MailboxToken
    func invalidate(forEndpoint baseUrl: String, room: String?, failedToken: String?) async
}

public extension MailboxTokenProvider {
    func invalidate(forEndpoint baseUrl: String, room: String?) async {
        await invalidate(forEndpoint: baseUrl, room: room, failedToken: nil)
    }
}

/// Shared actor that mints tokens at `GET <baseUrl>/mailbox-credentials`,
/// sending `Origin` when configured, coalescing concurrent mints into one
/// in-flight request, renewing before expiry, and invalidating on HTTP 401.
public actor OpenMintMailboxTokenProvider: MailboxTokenProvider {
    public static let defaultRenewBeforeSeconds: TimeInterval = 300

    private let originHeader: String?
    private let hostHeader: String?
    let proxy: ProxyConfig?
    private let allowCleartext: Bool
    private let ttlSeconds: Int?
    private let scopeToRoom: Bool
    private let renewBeforeSeconds: TimeInterval
    private let now: @Sendable () -> Date

    private var cache: [String: MailboxToken] = [:]
    private var inflight: [String: Task<MailboxToken, Error>] = [:]

    public init(
        originHeader: String? = nil,
        hostHeader: String? = nil,
        proxy: ProxyConfig? = nil,
        allowCleartext: Bool = false,
        ttlSeconds: Int? = nil,
        scopeToRoom: Bool = false,
        renewBeforeSeconds: TimeInterval = OpenMintMailboxTokenProvider.defaultRenewBeforeSeconds,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.originHeader = originHeader
        self.hostHeader = hostHeader
        self.proxy = proxy
        self.allowCleartext = allowCleartext
        self.ttlSeconds = ttlSeconds
        self.scopeToRoom = scopeToRoom
        self.renewBeforeSeconds = max(0, renewBeforeSeconds)
        self.now = now
    }

    private func cacheKey(baseUrl: String, room: String?) -> String {
        let norm = baseUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if scopeToRoom, let room, !room.isEmpty {
            return "\(norm)|\(room)"
        }
        return "\(norm)|*"
    }

    public func token(forEndpoint baseUrl: String, room: String?) async throws -> MailboxToken {
        let norm = baseUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let key = cacheKey(baseUrl: norm, room: room)
        if let existing = cache[key], existing.expiresAt.timeIntervalSince(now()) > renewBeforeSeconds {
            return existing
        }
        if let task = inflight[key] {
            return try await task.value
        }
        let origin = self.originHeader
        let host = self.hostHeader
        let proxy = self.proxy
        let cleartext = self.allowCleartext
        let ttlParam = self.ttlSeconds
        let reqRoom = self.scopeToRoom ? room : nil
        let clock = self.now
        let task = Task<MailboxToken, Error> {
            let parsed = try ParsedURL.parse(norm)
            try checkTransportSecurity(parsed, allowCleartext: cleartext, hasProxy: proxy != nil)
            var url = "\(norm)/mailbox-credentials"
            var query: [String] = []
            if let reqRoom, !reqRoom.isEmpty {
                query.append("room=\(encodeURIComponent(reqRoom))")
            }
            if let ttlParam {
                query.append("ttl=\(ttlParam)")
            }
            if !query.isEmpty {
                url += "?\(query.joined(separator: "&"))"
            }
            var headers: [String: String] = [:]
            if let origin, !origin.isEmpty {
                headers["Origin"] = origin
            }
            let resp = try await httpRequestAsync(
                method: "GET",
                url: url,
                hostHeader: host,
                headers: headers,
                body: nil,
                proxy: proxy,
                allowCleartext: cleartext,
                maxBodyBytes: 65_536,
                timeoutSeconds: kMailboxMetaTimeoutSeconds
            )
            guard (200..<300).contains(resp.status) else {
                throw Ap2pError.http(resp.status, String(decoding: resp.body, as: UTF8.self))
            }
            let obj = try JSONSerialization.jsonObject(with: resp.body) as? [String: Any]
            guard let t = obj?["token"] as? String, !t.isEmpty, !containsControlChars(t) else {
                throw Ap2pError.transport("missing or invalid mailbox token")
            }
            let expiresAt: Date
            if let expEpoch = obj?["expires_at"] as? Double {
                expiresAt = Date(timeIntervalSince1970: expEpoch)
            } else if let expInt = obj?["expires_at"] as? Int {
                expiresAt = Date(timeIntervalSince1970: TimeInterval(expInt))
            } else {
                let rawTtl = (obj?["ttl"] as? Double)
                    ?? (obj?["ttl_s"] as? Double)
                    ?? (obj?["ttl"] as? Int).map(Double.init)
                    ?? 3600
                let ttl = rawTtl.isFinite ? max(0, min(rawTtl, 86_400)) : 3600
                expiresAt = clock().addingTimeInterval(ttl)
            }
            return MailboxToken(token: t, expiresAt: expiresAt, room: obj?["room"] as? String)
        }
        inflight[key] = task
        defer { inflight[key] = nil }
        let minted = try await task.value
        cache[key] = minted
        return minted
    }

    public func invalidate(forEndpoint baseUrl: String, room: String?, failedToken: String? = nil) {
        let key = cacheKey(baseUrl: baseUrl, room: room)
        if let failedToken, let current = cache[key], current.token != failedToken {
            return
        }
        cache[key] = nil
    }

    public nonisolated func configuredProxyUrl() -> String? {
        proxy?.url
    }
}

/// Shared actor wrapping a caller-supplied async token fetcher (e.g. backend minting)
/// with expiry caching, concurrent request coalescing, and HTTP 401 invalidation.
public actor CustomMailboxTokenProvider: MailboxTokenProvider {
    private let fetcher: @Sendable (String, String?) async throws -> MailboxToken
    private let renewBeforeSeconds: TimeInterval
    private let scopeToRoom: Bool
    private let now: @Sendable () -> Date
    private var cache: [String: MailboxToken] = [:]
    private var inflight: [String: Task<MailboxToken, Error>] = [:]

    public init(
        renewBeforeSeconds: TimeInterval = 30,
        scopeToRoom: Bool = false,
        now: @escaping @Sendable () -> Date = { Date() },
        fetcher: @escaping @Sendable (_ baseUrl: String, _ room: String?) async throws -> MailboxToken
    ) {
        self.renewBeforeSeconds = max(0, renewBeforeSeconds)
        self.scopeToRoom = scopeToRoom
        self.now = now
        self.fetcher = fetcher
    }

    private func cacheKey(baseUrl: String, room: String?) -> String {
        let norm = baseUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if scopeToRoom, let room, !room.isEmpty {
            return "\(norm)|\(room)"
        }
        return "\(norm)|*"
    }

    public func token(forEndpoint baseUrl: String, room: String?) async throws -> MailboxToken {
        let norm = baseUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let key = cacheKey(baseUrl: norm, room: room)
        if let existing = cache[key], existing.expiresAt.timeIntervalSince(now()) > renewBeforeSeconds {
            return existing
        }
        if let task = inflight[key] {
            return try await task.value
        }
        let fn = self.fetcher
        let reqRoom = self.scopeToRoom ? room : nil
        let task = Task<MailboxToken, Error> {
            try await fn(norm, reqRoom)
        }
        inflight[key] = task
        defer { inflight[key] = nil }
        let minted = try await task.value
        cache[key] = minted
        return minted
    }

    public func invalidate(forEndpoint baseUrl: String, room: String?, failedToken: String? = nil) {
        let key = cacheKey(baseUrl: baseUrl, room: room)
        if let failedToken, let current = cache[key], current.token != failedToken {
            return
        }
        cache[key] = nil
    }
}

public struct MailboxEndpoint: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public var baseUrl: String
    public var token: String?
    public var hostHeader: String?
    public var originHeader: String?
    public var tokenProvider: (any MailboxTokenProvider)?
    public var proxy: ProxyConfig?
    public var allowCleartext: Bool

    public init(
        baseUrl: String,
        token: String? = nil,
        hostHeader: String? = nil,
        originHeader: String? = nil,
        tokenProvider: (any MailboxTokenProvider)? = nil,
        proxy: ProxyConfig? = nil,
        allowCleartext: Bool = false
    ) {
        self.baseUrl = baseUrl
        self.token = token
        self.hostHeader = hostHeader
        self.originHeader = originHeader
        self.tokenProvider = tokenProvider
        self.proxy = proxy
        self.allowCleartext = allowCleartext
    }

    public var description: String { "MailboxEndpoint(baseUrl: \(baseUrl), <redacted>)" }
    public var debugDescription: String { description }
}

/// Decrypted mailbox message with its persistence metadata (`bucket` and decimal `seq`).
public struct MailboxEnvelope: Sendable, Equatable {
    public let endpointIndex: Int
    public let bucket: String
    public let seq: String
    public let id: String?
    public let timestampMs: UInt64?
    public let kind: String
    public let payloadJSON: String
    public let binaryData: Data?

    public init(
        endpointIndex: Int,
        bucket: String,
        seq: String,
        id: String? = nil,
        timestampMs: UInt64? = nil,
        kind: String,
        payloadJSON: String,
        binaryData: Data? = nil
    ) {
        self.endpointIndex = endpointIndex
        self.bucket = bucket
        self.seq = seq
        self.id = id
        self.timestampMs = timestampMs
        self.kind = kind
        self.payloadJSON = payloadJSON
        self.binaryData = binaryData
    }
}

/// Paged read result from `MailboxClient.replay(bucket:after:before:limit:endpointIndex:)`.
public struct MailboxReplayPage: Sendable, Equatable {
    public let items: [MailboxEnvelope]
    public let hasMore: Bool
    public let oldestSeq: String?
    public let latestSeq: String?
    public let gap: Bool
}

public struct MailboxPollResult: Sendable {
    public let messages: [String]
    public let errors: [String]
}

public struct MailboxEnvelopePollResult: Sendable {
    public let messages: [MailboxEnvelope]
    public let errors: [String]
}

private let kMailboxMetaTimeoutSeconds = 30
private let kMailboxPollTimeoutSeconds = 60
private let kMailboxDefaultPageLimit = 50
private let kMailboxSlowPageLimit = 5
private let kMailboxMaxPages = 64

private func mailboxDepositTimeoutSeconds(_ numBytes: Int) -> Int {
    let n = max(0, numBytes)
    let (q, r) = n.quotientAndRemainder(dividingBy: 1024)
    return max(30, q + (r > 0 ? 1 : 0)) + 15
}

private func isMailboxTimeoutError(_ error: Error) -> Bool {
    let s = String(describing: error).lowercased()
    return s.contains("timed out") || s.contains("timeout") || s.contains("errno \(EAGAIN)") || s.contains("errno \(EWOULDBLOCK)") || s.contains("errno \(ETIMEDOUT)")
}

/// Exact unsigned decimal integer comparison (`nil` if either input is not digits).
func compareDecimalSeq(_ a: String, _ b: String) -> ComparisonResult? {
    let da = a.trimmingCharacters(in: .whitespaces)
    let db = b.trimmingCharacters(in: .whitespaces)
    guard !da.isEmpty, !db.isEmpty,
          da.allSatisfy({ $0.isASCII && $0.isNumber }),
          db.allSatisfy({ $0.isASCII && $0.isNumber }) else {
        return nil
    }
    let sa = da.drop(while: { $0 == "0" })
    let sb = db.drop(while: { $0 == "0" })
    if sa.count < sb.count { return .orderedAscending }
    if sa.count > sb.count { return .orderedDescending }
    if sa < sb { return .orderedAscending }
    if sa > sb { return .orderedDescending }
    return .orderedSame
}

/// Arbitrary-width unsigned decimal integer `+ 1` (`nil` if input is not ASCII digits).
func incrementDecimalSeq(_ s: String) -> String? {
    let d = s.trimmingCharacters(in: .whitespaces)
    guard !d.isEmpty, d.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
    var digits = Array(d.utf8)
    var carry: UInt8 = 1
    for i in digits.indices.reversed() {
        let sum = (digits[i] - 0x30) + carry
        if sum >= 10 {
            digits[i] = 0x30 + (sum - 10)
            carry = 1
        } else {
            digits[i] = 0x30 + sum
            carry = 0
            break
        }
    }
    if carry > 0 { digits.insert(0x31, at: 0) }
    let trimmed = digits.drop(while: { $0 == 0x30 })
    return trimmed.isEmpty ? "0" : String(bytes: trimmed, encoding: .utf8)
}

private struct MailboxEndpointState: Sendable {
    let id: String
    let baseUrl: String
    let hostHeader: String?
    let originHeader: String?
    let tokenProvider: any MailboxTokenProvider
    let hasFixedToken: Bool
    let proxy: ProxyConfig?
    let allowCleartext: Bool
    var pageLimit: Int = kMailboxDefaultPageLimit
}

private actor FixedMailboxTokenProvider: MailboxTokenProvider {
    let tokenValue: MailboxToken
    init(_ token: String) {
        self.tokenValue = MailboxToken(token: token, expiresAt: .distantFuture)
    }
    func token(forEndpoint baseUrl: String, room: String?) async throws -> MailboxToken {
        tokenValue
    }
    func invalidate(forEndpoint baseUrl: String, room: String?, failedToken: String?) async {}
}

public actor MailboxClient: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    private var endpoints: [MailboxEndpointState]
    private let config: NamespaceConfig
    private let revocations: RevocationStore?
    private let engine: FfiMailboxEngine
    private let pollTimeoutSeconds: Int

    public init(
        baseUrl: String,
        config: NamespaceConfig,
        secret: RoomSecret,
        rotation: MailboxRotation = .dailyUtc(lookbackDays: 7),
        token: String? = nil,
        hostHeader: String? = nil,
        originHeader: String? = nil,
        tokenProvider: (any MailboxTokenProvider)? = nil,
        proxy: ProxyConfig? = nil,
        allowCleartext: Bool = false,
        revocations: RevocationStore? = nil,
        cursorsJSON: String? = nil,
        pollTimeoutSeconds: Int = 60
    ) throws {
        try self.init(
            endpoints: [
                MailboxEndpoint(
                    baseUrl: baseUrl,
                    token: token,
                    hostHeader: hostHeader,
                    originHeader: originHeader,
                    tokenProvider: tokenProvider,
                    proxy: proxy,
                    allowCleartext: allowCleartext
                )
            ],
            config: config,
            secret: secret,
            rotation: rotation,
            revocations: revocations,
            cursorsJSON: cursorsJSON,
            pollTimeoutSeconds: pollTimeoutSeconds
        )
    }

    public init(
        endpoints: [MailboxEndpoint],
        config: NamespaceConfig,
        secret: RoomSecret,
        rotation: MailboxRotation = .dailyUtc(lookbackDays: 7),
        revocations: RevocationStore? = nil,
        cursorsJSON: String? = nil,
        pollTimeoutSeconds: Int = 60
    ) throws {
        guard !endpoints.isEmpty else {
            throw Ap2pError.invalidArgument("at least one mailbox endpoint is required")
        }
        let anyProxy = endpoints.contains { $0.proxy != nil }
        var states: [MailboxEndpointState] = []
        for (idx, ep) in endpoints.enumerated() {
            let trimmed = ep.baseUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            guard !trimmed.isEmpty else {
                throw Ap2pError.invalidArgument("mailbox endpoint baseUrl must not be empty")
            }
            let parsed = try ParsedURL.parse(trimmed)
            let normHost = parsed.host.lowercased().hasSuffix(".")
                ? String(parsed.host.lowercased().dropLast())
                : parsed.host.lowercased()
            if normHost.hasSuffix(".onion") && ep.proxy == nil {
                throw Ap2pError.invalidArgument(".onion mailbox endpoint requires a proxy")
            }
            if anyProxy && ep.proxy == nil {
                throw Ap2pError.invalidArgument("cannot mix proxied and direct mailbox endpoints")
            }
            try checkTransportSecurity(parsed, allowCleartext: ep.allowCleartext, hasProxy: ep.proxy != nil)
            if let h = ep.hostHeader, containsControlChars(h) {
                throw Ap2pError.invalidArgument("control character in host header")
            }
            if let o = ep.originHeader, containsControlChars(o) {
                throw Ap2pError.invalidArgument("control character in origin header")
            }
            if let t = ep.token {
                guard !t.isEmpty, !containsControlChars(t) else {
                    throw Ap2pError.invalidArgument("invalid mailbox token")
                }
            }
            let provider: any MailboxTokenProvider
            let isFixed: Bool
            if let custom = ep.tokenProvider {
                if let open = custom as? OpenMintMailboxTokenProvider {
                    if ep.proxy?.url != open.configuredProxyUrl() {
                        throw Ap2pError.invalidArgument("OpenMintMailboxTokenProvider proxy must match endpoint proxy")
                    }
                }
                provider = custom
                isFixed = false
            } else if let t = ep.token {
                provider = FixedMailboxTokenProvider(t)
                isFixed = true
            } else {
                provider = OpenMintMailboxTokenProvider(
                    originHeader: ep.originHeader,
                    hostHeader: ep.hostHeader,
                    proxy: ep.proxy,
                    allowCleartext: ep.allowCleartext
                )
                isFixed = false
            }
            states.append(
                MailboxEndpointState(
                    id: "\(idx):\(trimmed)",
                    baseUrl: trimmed,
                    hostHeader: ep.hostHeader,
                    originHeader: ep.originHeader,
                    tokenProvider: provider,
                    hasFixedToken: isFixed,
                    proxy: ep.proxy,
                    allowCleartext: ep.allowCleartext
                )
            )
        }
        self.endpoints = states
        self.config = config
        self.revocations = revocations
        self.pollTimeoutSeconds = max(1, pollTimeoutSeconds)
        do {
            self.engine = try FfiMailboxEngine(
                cfg: config.raw,
                secret: secret.raw,
                rotationMode: rotation.mode,
                lookbackDays: rotation.lookbackDays
            )
            if let cursorsJSON, !cursorsJSON.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                try self.engine.importCursorsJson(cursorsJson: cursorsJSON)
            }
        } catch {
            throw mapFfiError(error)
        }
    }

    // MARK: - Cursor persistence & active buckets

    public func exportCursorsJSON() throws -> String {
        do { return try engine.exportCursorsJson() } catch { throw mapFfiError(error) }
    }

    public func importCursorsJSON(_ json: String) throws {
        do { try engine.importCursorsJson(cursorsJson: json) } catch { throw mapFfiError(error) }
    }

    public func setCursor(bucket: String, seq: String, endpointIndex: Int = 0) throws {
        guard endpoints.indices.contains(endpointIndex) else {
            throw Ap2pError.invalidArgument("endpointIndex out of bounds")
        }
        do {
            try engine.setCursorFor(endpointId: endpoints[endpointIndex].id, bucket: bucket, seqDecimal: seq)
        } catch {
            throw mapFfiError(error)
        }
    }

    public func activeBuckets(nowUnixS: UInt64? = nil, endpointIndex: Int = 0) throws -> [String] {
        guard endpoints.indices.contains(endpointIndex) else {
            throw Ap2pError.invalidArgument("endpointIndex out of bounds")
        }
        let nowS = nowUnixS ?? UInt64(max(0, Date().timeIntervalSince1970))
        do {
            let s = try engine.pollTargetsForJson(endpointId: endpoints[endpointIndex].id, nowUnixS: nowS)
            guard let arr = try JSONSerialization.jsonObject(with: Data(s.utf8)) as? [[String: Any]] else {
                return []
            }
            return arr.compactMap { $0["bucket"] as? String }
        } catch {
            throw mapFfiError(error)
        }
    }

    // MARK: - Request helper with automatic single 401 refresh

    private static func requestWithToken(
        ep: MailboxEndpointState,
        roomId: String?,
        method: String,
        url: String,
        extraHeaders: [String: String] = [:],
        body: Data? = nil,
        maxBodyBytes: Int = kMaxHttpBodyBytes,
        timeoutSeconds: Int
    ) async throws -> HttpResponse {
        for attempt in 0..<2 {
            let tok = try await ep.tokenProvider.token(forEndpoint: ep.baseUrl, room: roomId)
            var hdrs = extraHeaders
            hdrs["Authorization"] = "Bearer \(tok.token)"
            if let origin = ep.originHeader, !origin.isEmpty, hdrs["Origin"] == nil {
                hdrs["Origin"] = origin
            }
            let resp = try await httpRequestAsync(
                method: method,
                url: url,
                hostHeader: ep.hostHeader,
                headers: hdrs,
                body: body,
                proxy: ep.proxy,
                allowCleartext: ep.allowCleartext,
                maxBodyBytes: maxBodyBytes,
                timeoutSeconds: timeoutSeconds
            )
            if resp.status == 401 && attempt == 0 && !ep.hasFixedToken {
                await ep.tokenProvider.invalidate(forEndpoint: ep.baseUrl, room: roomId, failedToken: tok.token)
                continue
            }
            return resp
        }
        throw Ap2pError.transport("mailbox authentication retry exhausted")
    }

    // MARK: - Deposits (async non-blocking)

    public func depositJson(_ payload: Any) async throws -> String {
        let inner = try encodeJSONFragment(["kind": "msg", "payload": payload])
        return try await depositInner(String(decoding: inner, as: UTF8.self))
    }

    public func depositBinary(_ data: Data) async throws -> String {
        let inner = try encodeJSONFragment(["kind": "bin", "d": data.base64EncodedString()])
        return try await depositInner(String(decoding: inner, as: UTF8.self))
    }

    public func depositRevocationJSON(_ tombstoneJSON: String) async throws -> String {
        let nowS = UInt64(max(0, Date().timeIntervalSince1970))
        let depStr: String
        do {
            depStr = try engine.buildRevocationDepositJson(nowUnixS: nowS, tombstoneJson: tombstoneJSON)
        } catch {
            throw mapFfiError(error)
        }
        return try await sendDepositJSON(depStr)
    }

    private func depositInner(_ innerJSON: String) async throws -> String {
        let nowS = UInt64(max(0, Date().timeIntervalSince1970))
        let depStr: String
        do {
            depStr = try engine.buildDepositJson(nowUnixS: nowS, innerJson: innerJSON)
        } catch {
            throw mapFfiError(error)
        }
        return try await sendDepositJSON(depStr)
    }

    private func sendDepositJSON(_ depStr: String) async throws -> String {
        let dep = try JSONSerialization.jsonObject(with: Data(depStr.utf8)) as? [String: Any]
        guard let roomId = dep?["mailbox_room_id"] as? String,
              let blobB64 = dep?["blob_b64"] as? String,
              let blob = Data(base64Encoded: blobB64) else {
            throw Ap2pError.crypto("bad deposit payload")
        }
        let snapshot = endpoints
        let encodedRoom = encodeURIComponent(roomId)
        let timeoutSec = mailboxDepositTimeoutSeconds(blob.count)

        let outcomes = await withTaskGroup(of: (Int, String?, Error?).self) { group in
            for (idx, ep) in snapshot.enumerated() {
                group.addTask {
                    do {
                        let resp = try await Self.requestWithToken(
                            ep: ep,
                            roomId: roomId,
                            method: "POST",
                            url: "\(ep.baseUrl)/mailbox/v1/rooms/\(encodedRoom)/messages",
                            extraHeaders: ["Content-Type": "application/octet-stream"],
                            body: blob,
                            maxBodyBytes: kMaxHttpBodyBytes,
                            timeoutSeconds: timeoutSec
                        )
                        guard (200..<300).contains(resp.status) else {
                            throw Ap2pError.http(resp.status, String(decoding: resp.body, as: UTF8.self))
                        }
                        let obj = try? JSONSerialization.jsonObject(with: resp.body) as? [String: Any]
                        let seq = (obj?["seq"] as? String) ?? ""
                        return (idx, seq, nil)
                    } catch {
                        return (idx, nil, error)
                    }
                }
            }
            var list: [(Int, String?, Error?)] = []
            for await r in group { list.append(r) }
            return list
        }

        var firstSeq: String?
        var lastError: Error?
        for item in outcomes.sorted(by: { $0.0 < $1.0 }) {
            if let seq = item.1 {
                if firstSeq == nil { firstSeq = seq }
            } else if let e = item.2 {
                lastError = e
            }
        }
        if let seq = firstSeq { return seq }
        throw lastError ?? Ap2pError.transport("all mailbox endpoints failed")
    }

    // MARK: - Polling (async non-blocking, with bucket & seq envelopes)

    private func makeEnvelope(endpointIndex: Int, bucket: String, seq: String, id: String? = nil, timestampMs: UInt64? = nil, item: Any) -> MailboxEnvelope? {
        guard let d = try? encodeJSONFragment(item) else { return nil }
        let jsonStr = String(decoding: d, as: UTF8.self)
        let dict = item as? [String: Any]
        let kind = (dict?["kind"] as? String) ?? "unknown"
        let bin: Data? = (kind == "bin") ? (dict?["d"] as? String).flatMap { Data(base64Encoded: $0) } : nil
        return MailboxEnvelope(
            endpointIndex: endpointIndex,
            bucket: bucket,
            seq: seq,
            id: id,
            timestampMs: timestampMs,
            kind: kind,
            payloadJSON: jsonStr,
            binaryData: bin
        )
    }

    private func pollAllEnvelopes() async -> (result: MailboxEnvelopePollResult, healthy: Int) {
        let nowS = UInt64(max(0, Date().timeIntervalSince1970))
        struct PollBatch: Sendable {
            let bucket: String
            let oldest: String?
            let itemsJSON: String
            let metaBySeq: [String: (id: String?, tsMs: UInt64?)]
        }
        struct EpFetch: Sendable {
            let idx: Int
            let epId: String
            let pageLimit: Int
            let batches: [PollBatch]
            let errors: [String]
            let ok: Bool
        }
        let pollTo = self.pollTimeoutSeconds
        let snapshot = endpoints
        var epTargets: [(idx: Int, ep: MailboxEndpointState, targets: [(bucket: String, roomId: String, after: String?)])] = []
        var prepErrors: [String] = []
        for (idx, ep) in snapshot.enumerated() {
            do {
                let targetsStr = try engine.pollTargetsForJson(endpointId: ep.id, nowUnixS: nowS)
                guard let targets = try JSONSerialization.jsonObject(with: Data(targetsStr.utf8)) as? [[String: Any]] else {
                    prepErrors.append("malformed poll targets for endpoint \(idx)")
                    continue
                }
                let pairs: [(String, String, String?)] = targets.compactMap { t in
                    guard let b = t["bucket"] as? String, let r = t["mailbox_room_id"] as? String else { return nil }
                    return (b, r, t["after_seq"] as? String)
                }
                epTargets.append((idx, ep, pairs))
            } catch {
                prepErrors.append(String(describing: mapFfiError(error)))
            }
        }

        let fetches = await withTaskGroup(of: EpFetch.self) { group in
            for entry in epTargets {
                group.addTask {
                    let idx = entry.idx
                    let ep = entry.ep
                    var batches: [PollBatch] = []
                    var errs: [String] = []
                    var epOk = true
                    var epLimit = max(kMailboxSlowPageLimit, ep.pageLimit)
                    for t in entry.targets {
                        var cursor = (t.after?.isEmpty == false) ? t.after! : "0"
                        var oldest: String? = nil
                        var items: [[String: String]] = []
                        var metaBySeq: [String: (id: String?, tsMs: UInt64?)] = [:]
                        var bucketBytes = 0
                        var pages = 0
                        while pages < kMailboxMaxPages {
                            let lim = max(kMailboxSlowPageLimit, epLimit)
                            let url = "\(ep.baseUrl)/mailbox/v1/rooms/\(encodeURIComponent(t.roomId))/messages?after=\(encodeURIComponent(cursor))&limit=\(lim)"
                            do {
                                let resp = try await Self.requestWithToken(
                                    ep: ep,
                                    roomId: t.roomId,
                                    method: "GET",
                                    url: url,
                                    maxBodyBytes: kMaxHttpBodyBytes,
                                    timeoutSeconds: pollTo
                                )
                                if (resp.status == 408 || resp.status == 504) && lim > kMailboxSlowPageLimit {
                                    epLimit = kMailboxSlowPageLimit
                                    continue
                                }
                                if resp.status == 404 { break }
                                guard (200..<300).contains(resp.status) else {
                                    epOk = false
                                    errs.append("http \(resp.status) for bucket \(t.bucket)")
                                    break
                                }
                                let obj = try JSONSerialization.jsonObject(with: resp.body) as? [String: Any]
                                if oldest == nil {
                                    oldest = obj?["oldest_seq"] as? String
                                }
                                let msgs = (obj?["messages"] as? [[String: Any]]) ?? []
                                var maxStr: String? = nil
                                for m in msgs {
                                    if let seq = m["seq"] as? String, let pl = m["payload"] as? String {
                                        items.append(["seq": seq, "payload_b64": pl])
                                        let id = m["id"] as? String
                                        let ts = (m["ts"] as? NSNumber)?.uint64Value
                                        metaBySeq[seq] = (id, ts)
                                        bucketBytes += (pl.utf8.count * 3) / 4
                                        if let cmp = compareDecimalSeq(seq, maxStr ?? cursor), cmp == .orderedDescending {
                                            maxStr = seq
                                        }
                                    }
                                }
                                pages += 1
                                let hasMore = (obj?["has_more"] as? Bool) ?? false
                                if hasMore, let nextCur = maxStr, bucketBytes < 16 * 1024 * 1024 {
                                    cursor = nextCur
                                    continue
                                }
                                break
                            } catch {
                                if isMailboxTimeoutError(error) && lim > kMailboxSlowPageLimit {
                                    epLimit = kMailboxSlowPageLimit
                                    continue
                                }
                                epOk = false
                                errs.append(String(describing: error))
                                break
                            }
                        }
                        if !epOk { break }
                        if !items.isEmpty || oldest != nil {
                            if let itemsData = try? JSONSerialization.data(withJSONObject: items) {
                                batches.append(PollBatch(bucket: t.bucket, oldest: oldest, itemsJSON: String(decoding: itemsData, as: UTF8.self), metaBySeq: metaBySeq))
                            }
                        }
                    }
                    return EpFetch(idx: idx, epId: ep.id, pageLimit: epLimit, batches: batches, errors: errs, ok: epOk)
                }
            }
            var list: [EpFetch] = []
            for await f in group { list.append(f) }
            return list
        }

        var collected: [MailboxEnvelope] = []
        var errors: [String] = prepErrors
        var healthy = 0
        for fetch in fetches.sorted(by: { $0.idx < $1.idx }) {
            endpoints[fetch.idx].pageLimit = fetch.pageLimit
            var epOk = fetch.ok
            for b in fetch.batches {
                do {
                    let ingestedStr = try engine.ingestPolledItemsForJson(
                        endpointId: fetch.epId,
                        bucket: b.bucket,
                        oldestSeq: b.oldest,
                        itemsJson: b.itemsJSON
                    )
                    if let parsed = try JSONSerialization.jsonObject(with: Data(ingestedStr.utf8)) as? [[String: Any]] {
                        for entry in parsed {
                            guard let bucket = entry["bucket"] as? String,
                                  let seq = entry["seq"] as? String,
                                  let item = entry["value"] else { continue }
                            if let rev = revocations,
                               let dict = item as? [String: Any],
                               (dict["kind"] as? String) == "revoke",
                               let tomb = dict["tombstone"],
                               let tombData = try? JSONSerialization.data(withJSONObject: tomb) {
                                _ = try? rev.ingestTrackedJSON(
                                    config: config,
                                    tombstoneJSON: String(decoding: tombData, as: UTF8.self)
                                )
                            }
                            let meta = b.metaBySeq[seq]
                            if let env = makeEnvelope(endpointIndex: fetch.idx, bucket: bucket, seq: seq, id: meta?.id, timestampMs: meta?.tsMs, item: item) {
                                collected.append(env)
                            }
                        }
                    }
                } catch {
                    epOk = false
                    errors.append(String(describing: error))
                    break
                }
            }
            errors.append(contentsOf: fetch.errors)
            if epOk { healthy += 1 }
        }
        return (MailboxEnvelopePollResult(messages: collected, errors: errors), healthy)
    }

    public func pollMessages() async throws -> [MailboxEnvelope] {
        let (res, healthy) = await pollAllEnvelopes()
        if endpoints.count == 1 {
            if let firstErr = res.errors.first { throw Ap2pError.transport(firstErr) }
            return res.messages
        }
        if healthy == 0 {
            throw Ap2pError.transport(res.errors.first ?? "all mailbox endpoints failed")
        }
        return res.messages
    }

    public func pollMessagesPartial() async -> MailboxEnvelopePollResult {
        await pollAllEnvelopes().result
    }

    public func poll() async throws -> [String] {
        try await pollMessages().map(\.payloadJSON)
    }

    public func pollPartial() async -> MailboxPollResult {
        let r = await pollAllEnvelopes().result
        return MailboxPollResult(messages: r.messages.map(\.payloadJSON), errors: r.errors)
    }

    // MARK: - Paged replay (does NOT auto-advance poll() cursors)

    /// Fetches a single page from `bucket` (defaults to the current active write bucket)
    /// using `after` (forward) or `before` (backward), returning decrypted `MailboxEnvelope`
    /// items with their `seq` and `bucket` so callers can persist cursors strictly after commit.
    public func replay(
        bucket: String? = nil,
        after: String? = nil,
        before: String? = nil,
        limit: Int = 50,
        endpointIndex: Int = 0
    ) async throws -> MailboxReplayPage {
        guard endpoints.indices.contains(endpointIndex) else {
            throw Ap2pError.invalidArgument("endpointIndex out of bounds")
        }
        if after != nil && before != nil {
            throw Ap2pError.invalidArgument("pass either after or before, not both")
        }
        if let after, compareDecimalSeq(after, after) == nil {
            throw Ap2pError.invalidArgument("after must be an unsigned decimal sequence")
        }
        if let before, compareDecimalSeq(before, before) == nil {
            throw Ap2pError.invalidArgument("before must be an unsigned decimal sequence")
        }
        let clampedLimit = max(1, min(limit, 500))
        let ep = endpoints[endpointIndex]
        let nowS = UInt64(max(0, Date().timeIntervalSince1970))
        let targetsStr = try engine.pollTargetsForJson(endpointId: ep.id, nowUnixS: nowS)
        guard let targets = try JSONSerialization.jsonObject(with: Data(targetsStr.utf8)) as? [[String: Any]] else {
            throw Ap2pError.crypto("malformed poll targets")
        }
        let selected: [String: Any]?
        if let bucket {
            selected = targets.first { ($0["bucket"] as? String) == bucket }
        } else {
            selected = targets.last
        }
        guard let targetBucket = (bucket ?? (selected?["bucket"] as? String)),
              let roomId = (selected?["mailbox_room_id"] as? String) else {
            throw Ap2pError.invalidArgument("unknown mailbox bucket")
        }
        var q = ["limit=\(clampedLimit)"]
        if let after { q.append("after=\(encodeURIComponent(after))") }
        if let before { q.append("before=\(encodeURIComponent(before))") }
        let url = "\(ep.baseUrl)/mailbox/v1/rooms/\(encodeURIComponent(roomId))/messages?\(q.joined(separator: "&"))"
        let resp = try await Self.requestWithToken(
            ep: ep,
            roomId: roomId,
            method: "GET",
            url: url,
            maxBodyBytes: kMaxHttpBodyBytes,
            timeoutSeconds: pollTimeoutSeconds
        )
        if resp.status == 404 {
            let hadAfter = after.map { compareDecimalSeq($0, "0") != .orderedSame } ?? false
            return MailboxReplayPage(items: [], hasMore: false, oldestSeq: "0", latestSeq: "0", gap: hadAfter)
        }
        guard (200..<300).contains(resp.status) else {
            throw Ap2pError.http(resp.status, String(decoding: resp.body, as: UTF8.self))
        }
        guard let obj = try JSONSerialization.jsonObject(with: resp.body) as? [String: Any] else {
            throw Ap2pError.transport("invalid mailbox replay JSON")
        }
        let oldest = obj["oldest_seq"] as? String
        let latest = obj["latest_seq"] as? String
        let hasMore = (obj["has_more"] as? Bool) ?? false
        var gap = false
        if let after, compareDecimalSeq(after, "0") != .orderedSame, let oldest {
            if compareDecimalSeq(oldest, "0") == .orderedSame {
                gap = true
            } else if let nextAfter = incrementDecimalSeq(after),
                      compareDecimalSeq(nextAfter, oldest) == .orderedAscending {
                gap = true
            }
        }
        let rawMsgs = (obj["messages"] as? [[String: Any]]) ?? []
        var items: [MailboxEnvelope] = []
        for m in rawMsgs {
            guard let seq = m["seq"] as? String,
                  let b64 = m["payload"] as? String,
                  let blob = Data(base64Encoded: b64) else { continue }
            guard let openedStr = try? engine.openBlobInBucketJson(bucket: targetBucket, blob: blob),
                  let openedVal = try? JSONSerialization.jsonObject(with: Data(openedStr.utf8)) else {
                continue
            }
            if let rev = revocations,
               let dict = openedVal as? [String: Any],
               (dict["kind"] as? String) == "revoke",
               let tomb = dict["tombstone"],
               let tombData = try? JSONSerialization.data(withJSONObject: tomb) {
                _ = try? rev.ingestTrackedJSON(config: config, tombstoneJSON: String(decoding: tombData, as: UTF8.self))
            }
            let id = m["id"] as? String
            let ts = (m["ts"] as? NSNumber)?.uint64Value
            if let env = makeEnvelope(endpointIndex: endpointIndex, bucket: targetBucket, seq: seq, id: id, timestampMs: ts, item: openedVal) {
                items.append(env)
            }
        }
        return MailboxReplayPage(items: items, hasMore: hasMore, oldestSeq: oldest, latestSeq: latest, gap: gap)
    }

    public func dispose() {
        engine.dispose()
    }

    public nonisolated var description: String { "<redacted>" }
    public nonisolated var debugDescription: String { description }
    public nonisolated var customMirror: Mirror {
        Mirror(self, children: [])
    }
}
