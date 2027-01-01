import Foundation
import Ap2pFfi

public struct MailboxEndpoint: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public var baseUrl: String
    public var token: String?
    public var hostHeader: String?
    public var proxy: ProxyConfig?
    public var allowCleartext: Bool

    public init(
        baseUrl: String,
        token: String? = nil,
        hostHeader: String? = nil,
        proxy: ProxyConfig? = nil,
        allowCleartext: Bool = false
    ) {
        self.baseUrl = baseUrl
        self.token = token
        self.hostHeader = hostHeader
        self.proxy = proxy
        self.allowCleartext = allowCleartext
    }

    public var description: String { "MailboxEndpoint(baseUrl: \(baseUrl), <redacted>)" }
    public var debugDescription: String { description }
}

public struct MailboxPollResult: Sendable {
    public let messages: [String]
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

private struct MailboxEndpointState: Sendable {
    let id: String
    let baseUrl: String
    let hostHeader: String?
    let proxy: ProxyConfig?
    let allowCleartext: Bool
    var token: String?
    var tokenExpiresAtMs: Double
    var pageLimit: Int = kMailboxDefaultPageLimit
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
        proxy: ProxyConfig? = nil,
        allowCleartext: Bool = false,
        revocations: RevocationStore? = nil,
        pollTimeoutSeconds: Int = 60
    ) throws {
        try self.init(
            endpoints: [
                MailboxEndpoint(
                    baseUrl: baseUrl,
                    token: token,
                    hostHeader: hostHeader,
                    proxy: proxy,
                    allowCleartext: allowCleartext
                )
            ],
            config: config,
            secret: secret,
            rotation: rotation,
            revocations: revocations,
            pollTimeoutSeconds: pollTimeoutSeconds
        )
    }

    public init(
        endpoints: [MailboxEndpoint],
        config: NamespaceConfig,
        secret: RoomSecret,
        rotation: MailboxRotation = .dailyUtc(lookbackDays: 7),
        revocations: RevocationStore? = nil,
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
            if let t = ep.token {
                guard !t.isEmpty, !containsControlChars(t) else {
                    throw Ap2pError.invalidArgument("invalid mailbox token")
                }
            }
            states.append(
                MailboxEndpointState(
                    id: "\(idx):\(trimmed)",
                    baseUrl: trimmed,
                    hostHeader: ep.hostHeader,
                    proxy: ep.proxy,
                    allowCleartext: ep.allowCleartext,
                    token: ep.token,
                    tokenExpiresAtMs: ep.token == nil ? 0 : Double.greatestFiniteMagnitude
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
        } catch {
            throw mapFfiError(error)
        }
    }

    private static func fetchTokenIfNeeded(_ ep: MailboxEndpointState) throws -> (token: String, expiresAtMs: Double) {
        let nowMs = Date().timeIntervalSince1970 * 1000
        if let t = ep.token, nowMs + 30_000 < ep.tokenExpiresAtMs {
            return (t, ep.tokenExpiresAtMs)
        }
        let resp = try httpRequest(
            method: "GET",
            url: "\(ep.baseUrl)/mailbox-credentials",
            hostHeader: ep.hostHeader,
            headers: [:],
            body: nil,
            proxy: ep.proxy,
            allowCleartext: ep.allowCleartext,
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
        let ttl = (obj?["ttl"] as? Double) ?? (obj?["ttl_s"] as? Double) ?? (obj?["ttl"] as? Int).map(Double.init) ?? 3600
        return (t, nowMs + ttl * 1000)
    }

    public func depositJson(_ payload: Any) throws -> String {
        let inner = try encodeJSONFragment(["kind": "msg", "payload": payload])
        return try depositInner(String(decoding: inner, as: UTF8.self))
    }

    public func depositBinary(_ data: Data) throws -> String {
        let inner = try encodeJSONFragment(["kind": "bin", "d": data.base64EncodedString()])
        return try depositInner(String(decoding: inner, as: UTF8.self))
    }

    public func depositRevocationJSON(_ tombstoneJSON: String) throws -> String {
        let nowS = UInt64(max(0, Date().timeIntervalSince1970))
        let depStr: String
        do {
            depStr = try engine.buildRevocationDepositJson(nowUnixS: nowS, tombstoneJson: tombstoneJSON)
        } catch {
            throw mapFfiError(error)
        }
        return try sendDepositJSON(depStr)
    }

    private func depositInner(_ innerJSON: String) throws -> String {
        let nowS = UInt64(max(0, Date().timeIntervalSince1970))
        let depStr: String
        do {
            depStr = try engine.buildDepositJson(nowUnixS: nowS, innerJson: innerJSON)
        } catch {
            throw mapFfiError(error)
        }
        return try sendDepositJSON(depStr)
    }

    private func sendDepositJSON(_ depStr: String) throws -> String {
        let dep = try JSONSerialization.jsonObject(with: Data(depStr.utf8)) as? [String: Any]
        guard let roomId = dep?["mailbox_room_id"] as? String,
              let blobB64 = dep?["blob_b64"] as? String,
              let blob = Data(base64Encoded: blobB64) else {
            throw Ap2pError.crypto("bad deposit payload")
        }
        let snapshot = endpoints
        final class DepositBox: @unchecked Sendable {
            let lock = NSLock()
            var outcomes: [(idx: Int, seq: String?, token: String?, expiresAtMs: Double, err: Error?)] = []
        }
        let box = DepositBox()
        let group = DispatchGroup()
        let encodedRoom = encodeURIComponent(roomId)
        for (idx, ep) in snapshot.enumerated() {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { group.leave() }
                do {
                    let (tok, exp) = try Self.fetchTokenIfNeeded(ep)
                    let resp = try httpRequest(
                        method: "POST",
                        url: "\(ep.baseUrl)/mailbox/v1/rooms/\(encodedRoom)/messages",
                        hostHeader: ep.hostHeader,
                        headers: [
                            "Authorization": "Bearer \(tok)",
                            "Content-Type": "application/octet-stream",
                        ],
                        body: blob,
                        proxy: ep.proxy,
                        allowCleartext: ep.allowCleartext,
                        maxBodyBytes: kMaxHttpBodyBytes,
                        timeoutSeconds: mailboxDepositTimeoutSeconds(blob.count)
                    )
                    guard (200..<300).contains(resp.status) else {
                        throw Ap2pError.http(resp.status, String(decoding: resp.body, as: UTF8.self))
                    }
                    let obj = try? JSONSerialization.jsonObject(with: resp.body) as? [String: Any]
                    let seq = (obj?["seq"] as? String) ?? ""
                    box.lock.lock()
                    box.outcomes.append((idx, seq, tok, exp, nil))
                    box.lock.unlock()
                } catch {
                    box.lock.lock()
                    box.outcomes.append((idx, nil, nil, 0, error))
                    box.lock.unlock()
                }
            }
        }
        group.wait()
        var firstSeq: String?
        var lastError: Error?
        for item in box.outcomes.sorted(by: { $0.idx < $1.idx }) {
            if let t = item.token {
                endpoints[item.idx].token = t
                endpoints[item.idx].tokenExpiresAtMs = item.expiresAtMs
            }
            if let seq = item.seq {
                if firstSeq == nil { firstSeq = seq }
            } else if let e = item.err {
                lastError = e
            }
        }
        if let seq = firstSeq {
            return seq
        }
        throw lastError ?? Ap2pError.transport("all mailbox endpoints failed")
    }

    private func pollAll() -> (result: MailboxPollResult, healthy: Int) {
        let nowS = UInt64(max(0, Date().timeIntervalSince1970))
        struct PollBatch: Sendable {
            let bucket: String
            let oldest: String?
            let itemsJSON: String
        }
        let pollTo = self.pollTimeoutSeconds
        struct EpFetch: Sendable {
            let idx: Int
            let epId: String
            let token: String?
            let expiresAtMs: Double
            let pageLimit: Int
            let batches: [PollBatch]
            let errors: [String]
            let ok: Bool
        }
        let snapshot = endpoints
        var epTargets: [(idx: Int, ep: MailboxEndpointState, targets: [[String: Any]])] = []
        var prepErrors: [String] = []
        for (idx, ep) in snapshot.enumerated() {
            do {
                let targetsStr = try engine.pollTargetsForJson(endpointId: ep.id, nowUnixS: nowS)
                guard let targets = try JSONSerialization.jsonObject(with: Data(targetsStr.utf8)) as? [[String: Any]] else {
                    prepErrors.append("malformed poll targets for endpoint \(idx)")
                    continue
                }
                epTargets.append((idx, ep, targets))
            } catch {
                prepErrors.append(String(describing: mapFfiError(error)))
            }
        }
        final class PollBox: @unchecked Sendable {
            let lock = NSLock()
            var items: [EpFetch] = []
        }
        let box = PollBox()
        let group = DispatchGroup()
        for entry in epTargets {
            let idx = entry.idx
            let ep = entry.ep
            let targetPairs: [(bucket: String, roomId: String, after: String?)] = entry.targets.compactMap { t in
                guard let bucket = t["bucket"] as? String, let roomId = t["mailbox_room_id"] as? String else { return nil }
                return (bucket, roomId, t["after_seq"] as? String)
            }
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { group.leave() }
                let tok: String
                let exp: Double
                do {
                    (tok, exp) = try Self.fetchTokenIfNeeded(ep)
                } catch {
                    box.lock.lock()
                    box.items.append(EpFetch(idx: idx, epId: ep.id, token: nil, expiresAtMs: 0, pageLimit: ep.pageLimit, batches: [], errors: [String(describing: error)], ok: false))
                    box.lock.unlock()
                    return
                }
                var batches: [PollBatch] = []
                var errs: [String] = []
                var epOk = true
                var epLimit = max(kMailboxSlowPageLimit, ep.pageLimit)
                for t in targetPairs {
                    var cursor = (t.after?.isEmpty == false) ? t.after! : "0"
                    var oldest: String? = nil
                    var items: [[String: String]] = []
                    var bucketBytes = 0
                    var pages = 0
                    while pages < kMailboxMaxPages {
                        let lim = max(kMailboxSlowPageLimit, epLimit)
                        let url = "\(ep.baseUrl)/mailbox/v1/rooms/\(encodeURIComponent(t.roomId))/messages?after=\(encodeURIComponent(cursor))&limit=\(lim)"
                        do {
                            let resp = try httpRequest(
                                method: "GET",
                                url: url,
                                hostHeader: ep.hostHeader,
                                headers: ["Authorization": "Bearer \(tok)"],
                                proxy: ep.proxy,
                                allowCleartext: ep.allowCleartext,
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
                            let curNum = UInt64(cursor) ?? 0
                            var maxNum = curNum
                            var maxStr: String? = nil
                            for m in msgs {
                                if let seq = m["seq"] as? String, let pl = m["payload"] as? String {
                                    items.append(["seq": seq, "payload_b64": pl])
                                    bucketBytes += (pl.utf8.count * 3) / 4
                                    if let sn = UInt64(seq), sn > maxNum {
                                        maxNum = sn
                                        maxStr = seq
                                    }
                                }
                            }
                            pages += 1
                            let hasMore = (obj?["has_more"] as? Bool) ?? false
                            if hasMore, let nextCur = maxStr, maxNum > curNum, bucketBytes < 16 * 1024 * 1024 {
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
                            batches.append(PollBatch(bucket: t.bucket, oldest: oldest, itemsJSON: String(decoding: itemsData, as: UTF8.self)))
                        }
                    }
                }
                box.lock.lock()
                box.items.append(EpFetch(idx: idx, epId: ep.id, token: tok, expiresAtMs: exp, pageLimit: epLimit, batches: batches, errors: errs, ok: epOk))
                box.lock.unlock()
            }
        }
        group.wait()

        var collected: [String] = []
        var errors: [String] = prepErrors
        var healthy = 0
        for fetch in box.items.sorted(by: { $0.idx < $1.idx }) {
            endpoints[fetch.idx].pageLimit = fetch.pageLimit
            if let t = fetch.token {
                endpoints[fetch.idx].token = t
                endpoints[fetch.idx].tokenExpiresAtMs = fetch.expiresAtMs
            }
            var epOk = fetch.ok
            for b in fetch.batches {
                do {
                    let ingestedStr = try engine.ingestPolledForJson(
                        endpointId: fetch.epId,
                        bucket: b.bucket,
                        oldestSeq: b.oldest,
                        itemsJson: b.itemsJSON
                    )
                    if let parsed = try JSONSerialization.jsonObject(with: Data(ingestedStr.utf8)) as? [Any] {
                        for item in parsed {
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
                            if let d = try? encodeJSONFragment(item) {
                                collected.append(String(decoding: d, as: UTF8.self))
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
            if epOk {
                healthy += 1
            }
        }
        return (MailboxPollResult(messages: collected, errors: errors), healthy)
    }

    public func poll() throws -> [String] {
        let (res, healthy) = pollAll()
        if endpoints.count == 1 {
            if let firstErr = res.errors.first {
                throw Ap2pError.transport(firstErr)
            }
            return res.messages
        }
        if healthy == 0 {
            throw Ap2pError.transport(res.errors.first ?? "all mailbox endpoints failed")
        }
        return res.messages
    }

    public func pollPartial() throws -> MailboxPollResult {
        pollAll().result
    }

    public func dispose() {
        for idx in endpoints.indices {
            endpoints[idx].token = nil
            endpoints[idx].tokenExpiresAtMs = 0
        }
        engine.dispose()
    }

    public nonisolated var description: String { "<redacted>" }
    public nonisolated var debugDescription: String { "<redacted>" }
    public nonisolated var customMirror: Mirror { Mirror(self, children: []) }
}
