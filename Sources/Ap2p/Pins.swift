import Foundation
import Ap2pFfi

public let kDefaultBlobChunkSize: UInt32 = 65_536
public let kMinBlobChunkSize: UInt32 = 4_096
public let kMaxBlobChunkSize: UInt32 = 1_048_576
public let kDefaultMaxCarBytes: Int = 64 * 1024 * 1024
public let kMaxBlobBytes: Int = 256 * 1024 * 1024
private let kMaxBlobChunks: Int = 16_384
public let kMaxBlockResponseBytes: Int = 1_052_672
public let kDefaultMaxStreamBlobBytes: UInt64 = 64 * 1024 * 1024
public let kDefaultStreamWindowChunks: Int = 8
public let kDefaultMaxConcurrentTransfers: Int = 8
public let kDefaultChunkedConcurrency: Int = 4
private let kPinMetaTimeoutSeconds = 30
private let kPinMinTransferTimeoutSeconds = 30
private let kPinCallHeadroomSeconds = 15
private let kPinMinBytesPerSec = 65_536
private let kPinBlockMinBytesPerSec = 1_024

public enum PinTransferMode: String, Sendable {
    case auto
    case car
    case chunked
}

public struct PinTransferOptions: Sendable {
    public var chunkSize: UInt32
    public var transferMode: PinTransferMode
    public var concurrency: Int
    /// Resume-only 44-byte base64url blob key. MUST only be reused when retrying
    /// or resuming the exact same plaintext; reusing a key across distinct
    /// plaintexts breaks ChaCha20-Poly1305 nonce uniqueness.
    public var keyB64Url: String?
    public var maxBytes: Int?

    public init(
        chunkSize: UInt32 = kDefaultBlobChunkSize,
        transferMode: PinTransferMode = .auto,
        concurrency: Int = kDefaultChunkedConcurrency,
        keyB64Url: String? = nil,
        maxBytes: Int? = nil
    ) {
        self.chunkSize = chunkSize
        self.transferMode = transferMode
        self.concurrency = concurrency
        self.keyB64Url = keyB64Url
        self.maxBytes = maxBytes
    }
}

internal func pinTransferTimeoutSeconds(_ numBytes: Int) -> Int {
    let n = max(0, numBytes)
    let (q, r) = n.quotientAndRemainder(dividingBy: kPinMinBytesPerSec)
    return max(kPinMinTransferTimeoutSeconds, q + (r > 0 ? 1 : 0)) + kPinCallHeadroomSeconds
}

internal func pinBlockTimeoutSeconds(_ numBytes: Int) -> Int {
    let n = max(0, numBytes)
    let (q, r) = n.quotientAndRemainder(dividingBy: kPinBlockMinBytesPerSec)
    return max(kPinMinTransferTimeoutSeconds, q + (r > 0 ? 1 : 0)) + kPinCallHeadroomSeconds
}

private func estimatedCarBytes(size: UInt64, chunkSize: UInt32) -> UInt64 {
    let cs = UInt64(max(kMinBlobChunkSize, chunkSize))
    let n: UInt64 = size == 0 ? 1 : (size + cs - 1) / cs
    return size &+ n &* 128 &+ 256
}

private func ap2bSha256(_ data: Data) -> Data {
    // raw CIDv1 = [0x01, 0x55, 0x12, 0x20, <32-byte sha256>]
    let cid = BlobCodec.cidRaw(data)
    return Data(cid.subdata(in: 4..<36))
}

private func ap2bMerkleRoot(_ encChunks: [Data]) -> Data {
    if encChunks.isEmpty {
        return ap2bSha256(Data("ap2b-v1-empty".utf8))
    }
    var level: [Data] = encChunks.map { ct in
        var buf = Data(capacity: 1 + ct.count)
        buf.append(0x00)
        buf.append(ct)
        return ap2bSha256(buf)
    }
    while level.count > 1 {
        var next: [Data] = []
        next.reserveCapacity((level.count + 1) / 2)
        var i = 0
        while i < level.count {
            if i + 1 < level.count {
                var pair = Data(capacity: 65)
                pair.append(0x01)
                pair.append(level[i])
                pair.append(level[i + 1])
                next.append(ap2bSha256(pair))
            } else {
                next.append(level[i])
            }
            i += 2
        }
        level = next
    }
    return level[0]
}

private func ctEq32(_ a: Data, _ b: Data) -> Bool {
    guard a.count == 32, b.count == 32 else { return false }
    var diff: UInt8 = 0
    for i in 0..<32 {
        diff |= a[a.startIndex + i] ^ b[b.startIndex + i]
    }
    return diff == 0
}

private struct PinStatusError: Error, LocalizedError {
    let status: Int
    let code: String
    let missing: [String]
    let message: String
    var errorDescription: String? { message }

    init(op: String, status: Int, body: Data) {
        self.status = status
        var c = ""
        var m: [String] = []
        if let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any] {
            if let cs = obj["error"] as? String { c = cs }
            if let arr = obj["missing"] as? [String] { m = arr }
        }
        self.code = c
        self.missing = m
        self.message = c.isEmpty ? "\(op) returned HTTP \(status)" : "\(op) returned HTTP \(status) (\(c))"
    }
}

private func isTransportPinError(_ error: Error) -> Bool {
    if error is PinStatusError { return false }
    if let ue = error as? URLError {
        switch ue.code {
        case .timedOut, .networkConnectionLost, .notConnectedToInternet,
             .cannotConnectToHost, .cannotFindHost, .dnsLookupFailed:
            return true
        default:
            return false
        }
    }
    let ns = error as NSError
    if ns.domain == NSURLErrorDomain {
        switch URLError.Code(rawValue: ns.code) {
        case .timedOut, .networkConnectionLost, .notConnectedToInternet,
             .cannotConnectToHost, .cannotFindHost, .dnsLookupFailed:
            return true
        default:
            return false
        }
    }
    if case Ap2pError.transport(let msg) = error {
        let m = msg.lowercased()
        if m.contains("redirect") || m.contains("exceeded") || m.contains("digest") || m.contains("merkle") || m.contains("size limit") {
            return false
        }
        return true
    }
    return false
}

private func isCarFallbackError(_ error: Error) -> Bool {
    if let pe = error as? PinStatusError {
        return pe.status == 408 || pe.status == 413 || pe.status == 502 || pe.status == 503 || pe.status == 504
    }
    return isTransportPinError(error)
}

private func isTransientPinError(_ error: Error) -> Bool {
    if let pe = error as? PinStatusError {
        return pe.status == 408 || pe.status == 429 || pe.status == 500 || pe.status == 502 || pe.status == 503 || pe.status == 504
    }
    return isTransportPinError(error)
}

private func pinBackoffSeconds(status: Int?, attempt: Int) -> Double {
    let secs = (status == 429) ? min(32, 1 << min(5, attempt)) : min(4, 1 << min(2, attempt))
    return Double(secs)
}

private func buildCanonicalManifest(chunkSize: UInt32, totalSize: UInt64, rootB64u: String, chunkCids: [String]) throws -> (String, Data) {
    let cidsJsonData = try JSONSerialization.data(withJSONObject: chunkCids)
    let cidsJson = String(decoding: cidsJsonData, as: UTF8.self)
    let expected = try canonicalManifestCid(chunkSize: chunkSize, totalSize: totalSize, merkleRootB64url: rootB64u, chunkCids: chunkCids)
    let rawStr = "{\"v\":1,\"chunk_size\":\(chunkSize),\"size\":\(totalSize),\"merkle_root\":\"\(rootB64u)\",\"chunks\":\(cidsJson)}"
    let raw = Data(rawStr.utf8)
    let actual = try BlobCodec.cidToBase32(BlobCodec.cidRaw(raw))
    guard actual == expected else {
        throw Ap2pError.crypto("manifest canonical CID mismatch")
    }
    return (actual, raw)
}

public struct BlobDescriptor: Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public var v: Int
    public var cid: String
    public var key: String
    public var size: UInt64
    public var merkle_root: String
    public var chunk_size: UInt32
    public var url: String?

    public init(v: Int, cid: String, key: String, size: UInt64, merkle_root: String, chunk_size: UInt32, url: String? = nil) {
        self.v = v
        self.cid = cid
        self.key = key
        self.size = size
        self.merkle_root = merkle_root
        self.chunk_size = chunk_size
        self.url = url
    }

    public var description: String { "BlobDescriptor(cid: \(cid), size: \(size), key: <redacted>)" }
    public var debugDescription: String { description }
}

public enum BlobCodec {
    public static func generateKey() -> String { generateBlobKey() }

    public static func packCar(_ plaintext: Data, keyB64Url: String, chunkSize: UInt32 = kDefaultBlobChunkSize) throws -> (BlobDescriptor, Data) {
        let packed = try packEncryptedBlobToCar(plaintext: plaintext, keyB64url: keyB64Url, chunkSize: chunkSize)
        let desc = try JSONDecoder().decode(BlobDescriptor.self, from: Data(packed.descriptorJson.utf8))
        return (desc, packed.carBytes)
    }

    public static func unpackCar(_ carBytes: Data, descriptor: BlobDescriptor, maxCarBytes: Int = kDefaultMaxCarBytes) throws -> Data {
        var clean = descriptor
        clean.url = nil
        let json = String(decoding: try JSONEncoder().encode(clean), as: UTF8.self)
        return try unpackAndDecryptCar(carBytes: carBytes, descriptorJson: json, maxCarBytes: UInt32(maxCarBytes))
    }

    public static func verifyPlaintext(_ descriptor: BlobDescriptor, plaintext: Data) -> Bool {
        guard let data = try? JSONEncoder().encode(descriptor) else { return false }
        return verifyBlobPlaintext(descriptorJson: String(decoding: data, as: UTF8.self), plaintext: plaintext)
    }

    public static func cidRaw(_ data: Data) -> Data { cidv1RawFromBytes(data: data) }
    public static func cidToBase32(_ cidBytes: Data) throws -> String { try cidv1ToBase32(cidBytes: cidBytes) }
    public static func cidFromBase32(_ cidStr: String) throws -> Data { try cidv1FromBase32(cidStr: cidStr) }
    public static func cidVerify(_ cidBytes: Data, data: Data) -> Bool { cidv1VerifyBytes(cidBytes: cidBytes, data: data) }
    public static func verifyMerkleProof(leaf: Data, proof: Data, expectedRoot: Data) -> Bool {
        verifyBlobMerkleProof(leafBytes: leaf, proofBytes: proof, expectedRoot: expectedRoot)
    }
    public static func encodeAp2f(_ frame: FfiAp2fFrame) throws -> Data { try encodeAp2fFrame(frame: frame) }
    public static func decodeAp2f(_ data: Data) -> FfiAp2fFrame? { decodeAp2fFrame(bytes: data) }
}

private func pinBase64UrlEncode(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

private func pinBase64UrlDecode(_ s: String) -> Data? {
    var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    let rem = b.count % 4
    if rem == 2 { b += "==" } else if rem == 3 { b += "=" } else if rem == 1 { return nil }
    return Data(base64Encoded: b)
}

public struct PinEndpoint: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public var baseUrl: String
    public var token: String?
    public var hostHeader: String?
    public var originHeader: String?
    public var proxy: ProxyConfig?
    public var allowCleartext: Bool

    public init(baseUrl: String, token: String? = nil, hostHeader: String? = nil, originHeader: String? = nil, proxy: ProxyConfig? = nil, allowCleartext: Bool = false) {
        self.baseUrl = baseUrl
        self.token = token
        self.hostHeader = hostHeader
        self.originHeader = originHeader
        self.proxy = proxy
        self.allowCleartext = allowCleartext
    }

    public var description: String { "PinEndpoint(baseUrl: \(baseUrl), <redacted>)" }
    public var debugDescription: String { description }
}

private struct PinEndpointState: Sendable {
    let baseUrl: String
    let hostHeader: String?
    let originHeader: String?
    let proxy: ProxyConfig?
    let allowCleartext: Bool
    var token: String?
    var tokenExpiresAtMs: Double
}

public actor PinClient: CustomStringConvertible, CustomDebugStringConvertible {
    private var endpoints: [PinEndpointState]
    private let allowWireUrl: Bool

    public nonisolated var description: String { "PinClient(<redacted>)" }
    public nonisolated var debugDescription: String { description }

    public init(baseUrl: String, token: String? = nil, hostHeader: String? = nil, originHeader: String? = nil, proxy: ProxyConfig? = nil, allowCleartext: Bool = false, allowWireUrl: Bool = false) throws {
        try self.init(endpoints: [PinEndpoint(baseUrl: baseUrl, token: token, hostHeader: hostHeader, originHeader: originHeader, proxy: proxy, allowCleartext: allowCleartext)], allowWireUrl: allowWireUrl)
    }

    public init(endpoints: [PinEndpoint], allowWireUrl: Bool = false) throws {
        guard !endpoints.isEmpty else {
            throw Ap2pError.invalidArgument("at least one pin endpoint is required")
        }
        let anyProxy = endpoints.contains { $0.proxy != nil }
        var states: [PinEndpointState] = []
        for ep in endpoints {
            let trimmed = ep.baseUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            guard !trimmed.isEmpty else {
                throw Ap2pError.invalidArgument("pin endpoint baseUrl must not be empty")
            }
            if !ep.allowCleartext && !validateBlobUrl(url: trimmed) {
                throw Ap2pError.invalidArgument("pin endpoint baseUrl must be https:// (or http:// for .onion or loopback) without userinfo")
            }
            let parsed = try ParsedURL.parse(trimmed)
            let normHost = parsed.host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
            if normHost.hasSuffix(".onion") && ep.proxy == nil {
                throw Ap2pError.invalidArgument(".onion pin endpoint requires a proxy")
            }
            if anyProxy && ep.proxy == nil {
                throw Ap2pError.invalidArgument("cannot mix proxied and direct pin endpoints")
            }
            states.append(PinEndpointState(
                baseUrl: trimmed,
                hostHeader: ep.hostHeader,
                originHeader: ep.originHeader,
                proxy: ep.proxy,
                allowCleartext: ep.allowCleartext,
                token: ep.token,
                tokenExpiresAtMs: (ep.token?.isEmpty == false) ? .infinity : 0
            ))
        }
        self.endpoints = states
        self.allowWireUrl = allowWireUrl
    }

    private func ensureToken(index: Int) throws -> String {
        let nowMs = Date().timeIntervalSince1970 * 1000.0
        let ep = endpoints[index]
        if let tok = ep.token, !tok.isEmpty, nowMs + 30_000.0 < ep.tokenExpiresAtMs {
            return tok
        }
        var hdrs: [String: String] = [:]
        if let o = ep.originHeader { hdrs["Origin"] = o }
        let resp = try httpRequest(
            method: "GET",
            url: "\(ep.baseUrl)/pin-credentials",
            hostHeader: ep.hostHeader,
            headers: hdrs,
            proxy: ep.proxy,
            allowCleartext: ep.allowCleartext,
            maxBodyBytes: 65_536
        )
        guard resp.status == 200 else {
            throw Ap2pError.transport("pin-credentials returned HTTP \(resp.status)")
        }
        guard let obj = try JSONSerialization.jsonObject(with: resp.body) as? [String: Any],
              let tok = obj["token"] as? String, !tok.isEmpty else {
            throw Ap2pError.transport("invalid pin-credentials response")
        }
        let ttl = (obj["ttl"] as? Double).flatMap { $0 > 0 ? $0 : nil } ?? 3600.0
        endpoints[index].token = tok
        endpoints[index].tokenExpiresAtMs = nowMs + ttl * 1000.0
        return tok
    }

    private func invalidateToken(index: Int, used: String) -> Bool {
        if !endpoints[index].tokenExpiresAtMs.isFinite { return false }
        if endpoints[index].token == used {
            endpoints[index].token = nil
            endpoints[index].tokenExpiresAtMs = 0
        }
        return true
    }

    private func prepareChunked(_ plaintext: Data, key: String, chunkSize: UInt32) throws -> (BlobDescriptor, Data, [(String, Data)]) {
        let totalSize = UInt64(plaintext.count)
        let cs = Int(chunkSize)
        let count = totalSize == 0 ? 1 : (plaintext.count + cs - 1) / cs
        var chunks: [(String, Data)] = []
        var encOnly: [Data] = []
        var cids: [String] = []
        chunks.reserveCapacity(count)
        encOnly.reserveCapacity(count)
        cids.reserveCapacity(count)
        for i in 0..<count {
            let slice: Data
            if totalSize == 0 {
                slice = Data()
            } else {
                let s = plaintext.startIndex + i * cs
                let e = min(plaintext.endIndex, s + cs)
                slice = Data(plaintext[s..<e])
            }
            let ct = try encryptBlobChunk(keyB64url: key, chunkSize: chunkSize, totalSize: totalSize, index: UInt32(i), isLast: i + 1 == count, plaintext: slice)
            let cid = try BlobCodec.cidToBase32(BlobCodec.cidRaw(ct))
            chunks.append((cid, ct))
            encOnly.append(ct)
            cids.append(cid)
        }
        let rootB64u = pinBase64UrlEncode(ap2bMerkleRoot(encOnly))
        let (manifestCid, manifestBytes) = try buildCanonicalManifest(chunkSize: chunkSize, totalSize: totalSize, rootB64u: rootB64u, chunkCids: cids)
        let desc = BlobDescriptor(v: 1, cid: manifestCid, key: key, size: totalSize, merkle_root: rootB64u, chunk_size: chunkSize)
        return (desc, manifestBytes, chunks)
    }

    private func hasBlockOn(index: Int, cidStr: String) -> Bool {
        guard let tok = try? ensureToken(index: index) else { return false }
        let ep = endpoints[index]
        var hdrs = ["Authorization": "Bearer \(tok)"]
        if let o = ep.originHeader { hdrs["Origin"] = o }
        guard let resp = try? httpRequest(method: "HEAD", url: "\(ep.baseUrl)/pins/v1/blocks/\(cidStr)", hostHeader: ep.hostHeader, headers: hdrs, proxy: ep.proxy, allowCleartext: ep.allowCleartext, maxBodyBytes: 4096, timeoutSeconds: kPinMetaTimeoutSeconds) else {
            return false
        }
        return resp.status == 200
    }

    private func putBlockOn(index: Int, cidStr: String, data: Data) async throws {
        let ep = endpoints[index]
        var lastErr: Error?
        var refreshed = false
        var attempt = 0
        while attempt < 7 {
            let tok = try ensureToken(index: index)
            var hdrs = ["Authorization": "Bearer \(tok)", "Content-Type": "application/octet-stream"]
            if let o = ep.originHeader { hdrs["Origin"] = o }
            do {
                let resp = try httpRequest(method: "PUT", url: "\(ep.baseUrl)/pins/v1/blocks/\(cidStr)", hostHeader: ep.hostHeader, headers: hdrs, body: data, proxy: ep.proxy, allowCleartext: ep.allowCleartext, maxBodyBytes: 65_536, timeoutSeconds: pinBlockTimeoutSeconds(data.count))
                if resp.status == 200 || resp.status == 201 { return }
                if resp.status == 401 && !refreshed && invalidateToken(index: index, used: tok) {
                    refreshed = true
                    continue
                }
                let err = PinStatusError(op: "PUT /pins/v1/blocks", status: resp.status, body: resp.body)
                if resp.status == 429 && attempt < 6 {
                    lastErr = err
                    try await Task.sleep(nanoseconds: UInt64(pinBackoffSeconds(status: 429, attempt: attempt) * 1_000_000_000))
                    attempt += 1
                    continue
                }
                if isTransientPinError(err) && attempt < 2 {
                    lastErr = err
                    try await Task.sleep(nanoseconds: UInt64(pinBackoffSeconds(status: resp.status, attempt: attempt) * 1_000_000_000))
                    attempt += 1
                    continue
                }
                throw err
            } catch {
                if error is PinStatusError || !isTransientPinError(error) || attempt >= 2 { throw error }
                lastErr = error
                try await Task.sleep(nanoseconds: UInt64(pinBackoffSeconds(status: nil, attempt: attempt) * 1_000_000_000))
                attempt += 1
            }
        }
        throw lastErr ?? Ap2pError.transport("PUT /pins/v1/blocks failed")
    }

    private func commitManifestOn(index: Int, rootCid: String, manifestBytes: Data) async throws {
        let ep = endpoints[index]
        var lastErr: Error?
        var refreshed = false
        var attempt = 0
        while attempt < 7 {
            let tok = try ensureToken(index: index)
            var hdrs = ["Authorization": "Bearer \(tok)", "Content-Type": "application/octet-stream"]
            if let o = ep.originHeader { hdrs["Origin"] = o }
            let resp = try httpRequest(method: "POST", url: "\(ep.baseUrl)/pins/v1/pins/\(rootCid)", hostHeader: ep.hostHeader, headers: hdrs, body: manifestBytes, proxy: ep.proxy, allowCleartext: ep.allowCleartext, maxBodyBytes: 262_144, timeoutSeconds: pinBlockTimeoutSeconds(manifestBytes.count))
            if resp.status == 200 || resp.status == 201 { return }
            if resp.status == 401 && !refreshed && invalidateToken(index: index, used: tok) {
                refreshed = true
                continue
            }
            let err = PinStatusError(op: "POST /pins/v1/pins", status: resp.status, body: resp.body)
            if resp.status == 429 && attempt < 6 {
                lastErr = err
                try await Task.sleep(nanoseconds: UInt64(pinBackoffSeconds(status: 429, attempt: attempt) * 1_000_000_000))
                attempt += 1
                continue
            }
            throw err
        }
        throw lastErr ?? Ap2pError.transport("POST /pins/v1/pins failed")
    }

    public func commitManifest(_ rootCid: String, manifestBytes: Data) async throws {
        let expected = try BlobCodec.cidFromBase32(rootCid)
        guard BlobCodec.cidVerify(expected, data: manifestBytes) else {
            throw Ap2pError.crypto("manifest bytes do not match rootCid")
        }
        var ok = 0
        var lastErr: Error?
        for i in endpoints.indices {
            do {
                try await commitManifestOn(index: i, rootCid: rootCid, manifestBytes: manifestBytes)
                ok += 1
            } catch {
                lastErr = error
            }
        }
        if ok == 0 { throw lastErr ?? Ap2pError.transport("commitManifest failed") }
    }

    private func uploadChunkedTo(index: Int, rootCid: String, manifestBytes: Data, chunks: [(String, Data)], probeFirst: Bool) async throws {
        var seen = Set<String>()
        var unique: [(String, Data)] = []
        for (c, d) in chunks where seen.insert(c).inserted {
            unique.append((c, d))
        }
        var confirmed = Set<String>()
        for repair in 0...1 {
            let todo = unique.filter { !confirmed.contains($0.0) }
            let doProbe = probeFirst || repair > 0
            for (cid, data) in todo {
                if !(doProbe && hasBlockOn(index: index, cidStr: cid)) {
                    try await putBlockOn(index: index, cidStr: cid, data: data)
                }
                confirmed.insert(cid)
            }
            do {
                try await commitManifestOn(index: index, rootCid: rootCid, manifestBytes: manifestBytes)
                return
            } catch let pe as PinStatusError where repair == 0 && pe.status == 400 && pe.code == "missing_blocks" {
                if pe.missing.isEmpty { confirmed.removeAll() }
                else { confirmed.subtract(pe.missing) }
                continue
            }
        }
    }

    public func putBlob(_ plaintext: Data, chunkSize: UInt32 = kDefaultBlobChunkSize) async throws -> BlobDescriptor {
        try await putBlobWithOptions(plaintext, options: PinTransferOptions(chunkSize: chunkSize, transferMode: .auto))
    }

    public func putBlobChunked(_ plaintext: Data, options: PinTransferOptions = PinTransferOptions()) async throws -> BlobDescriptor {
        var opts = options
        opts.transferMode = .chunked
        return try await putBlobWithOptions(plaintext, options: opts)
    }

    public func putBlobWithOptions(_ plaintext: Data, options: PinTransferOptions = PinTransferOptions()) async throws -> BlobDescriptor {
        guard plaintext.count <= kMaxBlobBytes else {
            throw Ap2pError.invalidArgument("blob exceeds 256 MiB limit")
        }
        guard options.chunkSize >= kMinBlobChunkSize && options.chunkSize <= kMaxBlobChunkSize else {
            throw Ap2pError.invalidArgument("chunkSize must be between 4096 and 1048576")
        }
        let chunkCount = plaintext.isEmpty ? 1 : (plaintext.count + Int(options.chunkSize) - 1) / Int(options.chunkSize)
        guard chunkCount <= kMaxBlobChunks else {
            throw Ap2pError.invalidArgument("blob exceeds maximum chunk count (16384); increase chunkSize")
        }
        let trimmedKey = options.keyB64Url?.trimmingCharacters(in: .whitespacesAndNewlines)
        let callerKey = (trimmedKey?.isEmpty == false)
        let key = callerKey ? trimmedKey! : BlobCodec.generateKey()
        let estCar = estimatedCarBytes(size: UInt64(plaintext.count), chunkSize: options.chunkSize)
        let tryCar = options.transferMode == .car || (options.transferMode == .auto && estCar <= UInt64(kDefaultMaxCarBytes))
        var carPack: (BlobDescriptor, Data)?
        if tryCar {
            let p = try BlobCodec.packCar(plaintext, keyB64Url: key, chunkSize: options.chunkSize)
            if p.1.count <= kDefaultMaxCarBytes { carPack = p }
            else if options.transferMode == .car { throw Ap2pError.invalidArgument("CAR exceeds 64 MiB limit") }
        }
        var prepared: (BlobDescriptor, Data, [(String, Data)])?
        var ok = 0
        var lastErr: Error?
        for i in endpoints.indices {
            let ep = endpoints[i]
            var fallback = false
            var epHandled = false
            if let (_, carBytes) = carPack {
                var refreshed = false
                for _ in 0..<2 {
                    let tok: String
                    do { tok = try ensureToken(index: i) } catch { lastErr = error; epHandled = true; break }
                    do {
                        var hdrs = ["Authorization": "Bearer \(tok)", "Content-Type": "application/vnd.ipld.car"]
                        if let o = ep.originHeader { hdrs["Origin"] = o }
                        let resp = try httpRequest(method: "POST", url: "\(ep.baseUrl)/pins/v1/car", hostHeader: ep.hostHeader, headers: hdrs, body: carBytes, proxy: ep.proxy, allowCleartext: ep.allowCleartext, maxBodyBytes: 1_048_576, timeoutSeconds: pinTransferTimeoutSeconds(carBytes.count))
                        if resp.status == 200 || resp.status == 201 {
                            ok += 1
                            epHandled = true
                            break
                        }
                        if resp.status == 401 && !refreshed && invalidateToken(index: i, used: tok) {
                            refreshed = true
                            continue
                        }
                        let err = PinStatusError(op: "POST /pins/v1/car", status: resp.status, body: resp.body)
                        if options.transferMode == .auto && isCarFallbackError(err) { fallback = true }
                        else { lastErr = err; epHandled = true }
                        break
                    } catch {
                        if options.transferMode == .auto && isCarFallbackError(error) { fallback = true }
                        else { lastErr = error; epHandled = true }
                        break
                    }
                }
                if epHandled { continue }
            }
            if prepared == nil {
                prepared = try prepareChunked(plaintext, key: key, chunkSize: options.chunkSize)
            }
            do {
                try await uploadChunkedTo(index: i, rootCid: prepared!.0.cid, manifestBytes: prepared!.1, chunks: prepared!.2, probeFirst: fallback || callerKey)
                ok += 1
            } catch {
                lastErr = error
            }
        }
        if ok == 0 { throw lastErr ?? Ap2pError.transport("all pin endpoints failed") }
        return prepared?.0 ?? carPack!.0
    }

    private func getBlockOn(index: Int, cidStr: String, maxBytes: Int) async throws -> Data {
        let ep = endpoints[index]
        let expected = try BlobCodec.cidFromBase32(cidStr)
        var lastErr: Error?
        var refreshed = false
        var attempt = 0
        while attempt < 7 {
            let tok = try ensureToken(index: index)
            var hdrs = ["Authorization": "Bearer \(tok)"]
            if let o = ep.originHeader { hdrs["Origin"] = o }
            do {
                let resp = try httpRequest(method: "GET", url: "\(ep.baseUrl)/pins/v1/blocks/\(cidStr)", hostHeader: ep.hostHeader, headers: hdrs, proxy: ep.proxy, allowCleartext: ep.allowCleartext, maxBodyBytes: maxBytes, timeoutSeconds: pinBlockTimeoutSeconds(maxBytes))
                if resp.status == 200 {
                    guard BlobCodec.cidVerify(expected, data: resp.body) else {
                        throw Ap2pError.crypto("block digest mismatch")
                    }
                    return resp.body
                }
                if resp.status == 401 && !refreshed && invalidateToken(index: index, used: tok) {
                    refreshed = true
                    continue
                }
                let err = PinStatusError(op: "GET /pins/v1/blocks", status: resp.status, body: resp.body)
                if resp.status == 429 && attempt < 6 {
                    lastErr = err
                    try await Task.sleep(nanoseconds: UInt64(pinBackoffSeconds(status: 429, attempt: attempt) * 1_000_000_000))
                    attempt += 1
                    continue
                }
                if isTransientPinError(err) && attempt < 2 {
                    lastErr = err
                    try await Task.sleep(nanoseconds: UInt64(pinBackoffSeconds(status: resp.status, attempt: attempt) * 1_000_000_000))
                    attempt += 1
                    continue
                }
                throw err
            } catch {
                if error is PinStatusError || !isTransientPinError(error) || attempt >= 2 { throw error }
                lastErr = error
                try await Task.sleep(nanoseconds: UInt64(pinBackoffSeconds(status: nil, attempt: attempt) * 1_000_000_000))
                attempt += 1
            }
        }
        throw lastErr ?? Ap2pError.transport("GET /pins/v1/blocks failed")
    }

    private func downloadChunkedFrom(index: Int, desc: BlobDescriptor) async throws -> Data {
        let manifestBytes = try await getBlockOn(index: index, cidStr: desc.cid, maxBytes: kMaxBlockResponseBytes)
        guard let obj = try JSONSerialization.jsonObject(with: manifestBytes) as? [String: Any],
              (obj["v"] as? Int) == 1,
              (obj["chunk_size"] as? UInt32 ?? (obj["chunk_size"] as? Int).map(UInt32.init)) == desc.chunk_size,
              (obj["size"] as? UInt64 ?? (obj["size"] as? Int).map(UInt64.init)) == desc.size,
              (obj["merkle_root"] as? String) == desc.merkle_root,
              let chunkCids = obj["chunks"] as? [String] else {
            throw Ap2pError.crypto("manifest does not match descriptor")
        }
        let expectedCount = desc.size == 0 ? 1 : Int((desc.size + UInt64(desc.chunk_size) - 1) / UInt64(desc.chunk_size))
        guard chunkCids.count == expectedCount else {
            throw Ap2pError.crypto("manifest chunk count mismatch")
        }
        let canonCid = try canonicalManifestCid(chunkSize: desc.chunk_size, totalSize: desc.size, merkleRootB64url: desc.merkle_root, chunkCids: chunkCids)
        guard canonCid == desc.cid else {
            throw Ap2pError.crypto("manifest CID does not match descriptor")
        }
        let maxChunkBytes = Int(desc.chunk_size) + 16
        var encChunks: [Data] = []
        encChunks.reserveCapacity(expectedCount)
        for cid in chunkCids {
            encChunks.append(try await getBlockOn(index: index, cidStr: cid, maxBytes: maxChunkBytes))
        }
        // Fail-closed: verify full Merkle root BEFORE decrypting any chunk.
        guard let expectedRoot = pinBase64UrlDecode(desc.merkle_root),
              ctEq32(ap2bMerkleRoot(encChunks), expectedRoot) else {
            throw Ap2pError.crypto("blob merkle_root mismatch")
        }
        var out = Data(capacity: Int(desc.size))
        for i in 0..<expectedCount {
            guard let pt = try decryptBlobChunk(keyB64url: desc.key, chunkSize: desc.chunk_size, totalSize: desc.size, index: UInt32(i), isLast: i + 1 == expectedCount, ciphertext: encChunks[i]) else {
                throw Ap2pError.crypto("chunk decryption failed")
            }
            out.append(pt)
        }
        guard UInt64(out.count) == desc.size else {
            throw Ap2pError.crypto("decrypted blob size mismatch")
        }
        return out
    }

    public func getBlob(_ descriptor: BlobDescriptor, maxCarBytes: Int? = nil) async throws -> Data {
        try await getBlobWithOptions(descriptor, options: PinTransferOptions(maxBytes: maxCarBytes))
    }

    public func getBlobChunked(_ descriptor: BlobDescriptor, options: PinTransferOptions = PinTransferOptions()) async throws -> Data {
        var opts = options
        opts.transferMode = .chunked
        return try await getBlobWithOptions(descriptor, options: opts)
    }

    public func getBlobWithOptions(_ descriptor: BlobDescriptor, options: PinTransferOptions = PinTransferOptions()) async throws -> Data {
        var clean = descriptor
        if !allowWireUrl { clean.url = nil }
        _ = try BlobCodec.cidFromBase32(clean.cid)
        let effMax = (options.maxBytes.map { $0 > 0 ? min($0, kMaxBlobBytes) : kMaxBlobBytes }) ?? kMaxBlobBytes
        guard clean.v == 1, clean.chunk_size >= kMinBlobChunkSize, clean.chunk_size <= kMaxBlobChunkSize, clean.size <= UInt64(effMax) else {
            throw Ap2pError.invalidArgument("invalid blob descriptor or size exceeds maxBytes")
        }
        let carCap = min(effMax, kDefaultMaxCarBytes)
        let estCar = estimatedCarBytes(size: clean.size, chunkSize: clean.chunk_size)
        let tryCar = options.transferMode == .car || (options.transferMode == .auto && estCar <= UInt64(carCap))
        let carTimeoutBytes = Int(min(UInt64(carCap), estCar &+ 65_536))
        var lastErr: Error?
        for i in endpoints.indices {
            let ep = endpoints[i]
            var fallback = false
            var epHandled = false
            if tryCar {
                var refreshed = false
                for _ in 0..<2 {
                    let tok: String
                    do { tok = try ensureToken(index: i) } catch { lastErr = error; epHandled = true; break }
                    do {
                        var hdrs = ["Authorization": "Bearer \(tok)"]
                        if let o = ep.originHeader { hdrs["Origin"] = o }
                        let resp = try httpRequest(method: "GET", url: "\(ep.baseUrl)/pins/v1/car/\(clean.cid)", hostHeader: ep.hostHeader, headers: hdrs, proxy: ep.proxy, allowCleartext: ep.allowCleartext, maxBodyBytes: carCap, timeoutSeconds: pinTransferTimeoutSeconds(carTimeoutBytes))
                        if resp.status == 200 {
                            do {
                                return try BlobCodec.unpackCar(resp.body, descriptor: clean, maxCarBytes: carCap)
                            } catch {
                                lastErr = error
                                epHandled = true
                                break
                            }
                        }
                        if resp.status == 401 && !refreshed && invalidateToken(index: i, used: tok) {
                            refreshed = true
                            continue
                        }
                        let err = PinStatusError(op: "GET /pins/v1/car", status: resp.status, body: resp.body)
                        if options.transferMode == .auto && isCarFallbackError(err) { fallback = true }
                        else { lastErr = err; epHandled = true }
                        break
                    } catch {
                        if options.transferMode == .auto && isCarFallbackError(error) { fallback = true }
                        else { lastErr = error; epHandled = true }
                        break
                    }
                }
            }
            if epHandled || (!fallback && options.transferMode == .car) { continue }
            do {
                return try await downloadChunkedFrom(index: i, desc: clean)
            } catch {
                lastErr = error
            }
        }
        throw lastErr ?? Ap2pError.transport("blob not found on any pin endpoint")
    }

    public func putBlock(_ data: Data) throws -> String {
        let cidStr = try BlobCodec.cidToBase32(BlobCodec.cidRaw(data))
        var ok = 0
        var lastErr: Error?
        for i in endpoints.indices {
            do {
                let tok = try ensureToken(index: i)
                let ep = endpoints[i]
                var hdrs = ["Authorization": "Bearer \(tok)", "Content-Type": "application/octet-stream"]
                if let o = ep.originHeader { hdrs["Origin"] = o }
                let resp = try httpRequest(method: "PUT", url: "\(ep.baseUrl)/pins/v1/blocks/\(cidStr)", hostHeader: ep.hostHeader, headers: hdrs, body: data, proxy: ep.proxy, allowCleartext: ep.allowCleartext, maxBodyBytes: 65_536, timeoutSeconds: pinBlockTimeoutSeconds(data.count))
                if resp.status == 200 || resp.status == 201 { ok += 1 }
                else { lastErr = Ap2pError.transport("PUT /pins/v1/blocks returned HTTP \(resp.status)") }
            } catch {
                lastErr = error
            }
        }
        if ok == 0 { throw lastErr ?? Ap2pError.transport("all pin endpoints failed") }
        return cidStr
    }

    public func getBlock(_ cidStr: String) throws -> Data {
        let expected = try BlobCodec.cidFromBase32(cidStr)
        var lastErr: Error?
        for i in endpoints.indices {
            do {
                let tok = try ensureToken(index: i)
                let ep = endpoints[i]
                var hdrs = ["Authorization": "Bearer \(tok)"]
                if let o = ep.originHeader { hdrs["Origin"] = o }
                let resp = try httpRequest(method: "GET", url: "\(ep.baseUrl)/pins/v1/blocks/\(cidStr)", hostHeader: ep.hostHeader, headers: hdrs, proxy: ep.proxy, allowCleartext: ep.allowCleartext, maxBodyBytes: kMaxBlockResponseBytes, timeoutSeconds: pinBlockTimeoutSeconds(kMaxBlockResponseBytes))
                guard resp.status == 200 else {
                    lastErr = Ap2pError.transport("GET /pins/v1/blocks returned HTTP \(resp.status)")
                    continue
                }
                guard BlobCodec.cidVerify(expected, data: resp.body) else {
                    lastErr = Ap2pError.crypto("block digest mismatch")
                    continue
                }
                return resp.body
            } catch {
                lastErr = error
            }
        }
        throw lastErr ?? Ap2pError.transport("block not found on any pin endpoint")
    }

    public func hasBlock(_ cidStr: String) throws -> Bool {
        _ = try BlobCodec.cidFromBase32(cidStr)
        for i in endpoints.indices {
            if let tok = try? ensureToken(index: i) {
                let ep = endpoints[i]
                var hdrs = ["Authorization": "Bearer \(tok)"]
                if let o = ep.originHeader { hdrs["Origin"] = o }
                if let resp = try? httpRequest(method: "HEAD", url: "\(ep.baseUrl)/pins/v1/blocks/\(cidStr)", hostHeader: ep.hostHeader, headers: hdrs, proxy: ep.proxy, allowCleartext: ep.allowCleartext, maxBodyBytes: 4096),
                   resp.status == 200 {
                    return true
                }
            }
        }
        return false
    }

    public func deletePin(_ cidStr: String) throws {
        _ = try BlobCodec.cidFromBase32(cidStr)
        var ok = false
        var lastErr: Error?
        for i in endpoints.indices {
            do {
                let tok = try ensureToken(index: i)
                let ep = endpoints[i]
                var hdrs = ["Authorization": "Bearer \(tok)"]
                if let o = ep.originHeader { hdrs["Origin"] = o }
                let resp = try httpRequest(method: "DELETE", url: "\(ep.baseUrl)/pins/v1/pins/\(cidStr)", hostHeader: ep.hostHeader, headers: hdrs, proxy: ep.proxy, allowCleartext: ep.allowCleartext, maxBodyBytes: 65_536)
                if resp.status == 200 || resp.status == 204 { ok = true }
                else { lastErr = Ap2pError.transport("DELETE /pins/v1/pins returned HTTP \(resp.status)") }
            } catch {
                lastErr = error
            }
        }
        if !ok { throw lastErr ?? Ap2pError.transport("deletePin failed") }
    }
}

private func readU32BE(_ d: Data, _ offset: Int) -> UInt32 {
    let b = d[d.index(d.startIndex, offsetBy: offset)..<d.index(d.startIndex, offsetBy: offset + 4)]
    var v: UInt32 = 0
    for byte in b { v = (v << 8) | UInt32(byte) }
    return v
}

private func writeU32BE(_ v: UInt32) -> Data {
    Data([UInt8((v >> 24) & 0xff), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)])
}

public final class BlobSender: @unchecked Sendable {
    public let transferId: Data
    public let transferIdHex: String
    public let targetPeer: String
    public let descriptor: BlobDescriptor
    private let encChunks: [Data]
    private let proofs: [Data]
    private let windowChunks: Int
    private var nextToSend = 0
    private var rangeEnd: Int
    private var acked = 0
    private var highWaterSent = 0
    private var rangeRequests = 0
    private let maxRangeRequests: Int

    public init(targetPeer: String, plaintext: Data, chunkSize: UInt32 = kDefaultBlobChunkSize, windowChunks: Int = kDefaultStreamWindowChunks) throws {
        var tid = Data(count: 16)
        let rc = tid.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        guard rc == errSecSuccess else {
            throw Ap2pError.crypto("SecRandomCopyBytes failed: \(rc)")
        }
        self.transferId = tid
        self.transferIdHex = tid.map { String(format: "%02x", $0) }.joined()
        self.targetPeer = targetPeer
        self.windowChunks = max(1, windowChunks)

        let key = BlobCodec.generateKey()
        let totalSize = UInt64(plaintext.count)
        let cs = Int(chunkSize)
        let count = totalSize == 0 ? 1 : Int((totalSize + UInt64(cs) - 1) / UInt64(cs))
        var chunks: [Data] = []
        var chunkCids: [String] = []
        for i in 0..<count {
            let slice: Data
            if totalSize == 0 {
                slice = Data()
            } else {
                let start = plaintext.index(plaintext.startIndex, offsetBy: i * cs)
                let end = plaintext.index(plaintext.startIndex, offsetBy: min(plaintext.count, (i + 1) * cs))
                slice = plaintext[start..<end]
            }
            let ct = try encryptBlobChunk(keyB64url: key, chunkSize: chunkSize, totalSize: totalSize, index: UInt32(i), isLast: i + 1 == count, plaintext: slice)
            chunks.append(ct)
            chunkCids.append(try BlobCodec.cidToBase32(BlobCodec.cidRaw(ct)))
        }
        let rootB64 = pinBase64UrlEncode(blobMerkleRoot(leaves: chunks))
        let manifestCid = try canonicalManifestCid(chunkSize: chunkSize, totalSize: totalSize, merkleRootB64url: rootB64, chunkCids: chunkCids)
        self.descriptor = BlobDescriptor(v: 1, cid: manifestCid, key: key, size: totalSize, merkle_root: rootB64, chunk_size: chunkSize)
        self.encChunks = chunks
        self.proofs = try (0..<count).map { try blobMerkleProof(leaves: chunks, index: UInt32($0)) }
        self.rangeEnd = count
        self.maxRangeRequests = max(16, count * 2)
    }

    public func offerFrame() throws -> Data {
        let body = try JSONEncoder().encode(descriptor)
        return try BlobCodec.encodeAp2f(FfiAp2fFrame(kind: 1, transferId: transferId, index: 0, total: UInt32(encChunks.count), targetPeer: targetPeer, body: body))
    }

    public func handleFrame(fromPeer: String, raw: Data) -> [Data] {
        guard fromPeer == targetPeer, let f = BlobCodec.decodeAp2f(raw), f.transferId == transferId else { return [] }
        guard let tp = f.targetPeer, !tp.isEmpty, tp != targetPeer else { return [] }
        let total = encChunks.count
        if f.kind == 2 && f.body.count == 8 {
            guard rangeRequests < maxRangeRequests else { return [] }
            let start = Int(readU32BE(f.body, 0))
            let end = min(Int(readU32BE(f.body, 4)), total)
            guard start < end else { return [] }
            rangeRequests += 1
            nextToSend = start
            rangeEnd = end
            acked = start
            highWaterSent = max(highWaterSent, start)
            return drainWindow()
        }
        if f.kind == 4 && f.body.count == 4 {
            let nxt = Int(readU32BE(f.body, 0))
            guard nxt <= highWaterSent && nxt > acked else { return [] }
            acked = nxt
            if acked == total && highWaterSent == total {
                if let done = try? BlobCodec.encodeAp2f(FfiAp2fFrame(kind: 5, transferId: transferId, index: UInt32(total), total: UInt32(total), targetPeer: targetPeer, body: Data())) {
                    return [done]
                }
                return []
            }
            return drainWindow()
        }
        return []
    }

    private func drainWindow() -> [Data] {
        var out: [Data] = []
        while nextToSend < rangeEnd && nextToSend >= acked && (nextToSend - acked) < windowChunks && out.count < windowChunks {
            let i = nextToSend
            nextToSend += 1
            highWaterSent = max(highWaterSent, nextToSend)
            let pr = proofs[i]
            let ct = encChunks[i]
            var body = Data([UInt8((pr.count >> 8) & 0xff), UInt8(pr.count & 0xff)])
            body.append(pr)
            body.append(ct)
            if let enc = try? BlobCodec.encodeAp2f(FfiAp2fFrame(kind: 3, transferId: transferId, index: UInt32(i), total: UInt32(encChunks.count), targetPeer: targetPeer, body: body)) {
                out.append(enc)
            }
        }
        return out
    }
}

private struct IncomingTransfer {
    let fromPeer: String
    let tidHex: String
    let tid: Data
    let desc: BlobDescriptor
    let expectedRoot: Data
    let totalChunks: Int
    var chunks: [Int: (String, Data)] = [:]
    var complete = false
    let seq: UInt64

    func nextContiguous() -> Int {
        var n = 0
        while chunks[n] != nil { n += 1 }
        return n
    }
}

public final class BlobReceiver: @unchecked Sendable {
    private let selfPeer: String
    private let maxBlobBytes: UInt64
    private let maxConcurrent: Int
    private let lock = NSLock()
    private var seq: UInt64 = 0
    private var transfers: [String: IncomingTransfer] = [:]

    public init(selfPeer: String, maxBlobBytes: UInt64 = kDefaultMaxStreamBlobBytes, maxConcurrent: Int = kDefaultMaxConcurrentTransfers) {
        self.selfPeer = selfPeer
        self.maxBlobBytes = maxBlobBytes
        self.maxConcurrent = max(1, maxConcurrent)
    }

    private func evictForPeerLocked(_ peer: String) {
        func evictFrom(_ targetPeer: String) -> Bool {
            let victim = transfers
                .filter { $0.value.fromPeer == targetPeer }
                .min { a, b in
                    if a.value.complete != b.value.complete { return !a.value.complete }
                    return a.value.seq < b.value.seq
                }?.key
            guard let victim else { return false }
            transfers.removeValue(forKey: victim)
            return true
        }
        if transfers.values.filter({ $0.fromPeer == peer }).count >= maxConcurrent {
            if evictFrom(peer) { return }
        }
        if transfers.count >= maxConcurrent * 8 {
            var counts: [String: Int] = [:]
            for v in transfers.values { counts[v.fromPeer, default: 0] += 1 }
            if let heavy = counts.max(by: { $0.value < $1.value })?.key {
                _ = evictFrom(heavy)
            }
        }
    }

    public func resumeRequest(_ tidHex: String) -> Data? {
        lock.lock(); defer { lock.unlock() }
        guard let tr = transfers.values.filter({ $0.tidHex == tidHex && !$0.complete }).max(by: { $0.seq < $1.seq }) else { return nil }
        let start = tr.nextContiguous()
        var body = writeU32BE(UInt32(start))
        body.append(writeU32BE(UInt32(tr.totalChunks)))
        return try? BlobCodec.encodeAp2f(FfiAp2fFrame(kind: 2, transferId: tr.tid, index: UInt32(start), total: UInt32(tr.totalChunks), targetPeer: tr.fromPeer, body: body))
    }

    public func takeCompleted(_ tidHex: String) -> Data? {
        lock.lock(); defer { lock.unlock() }
        guard let entry = transfers.filter({ $0.value.tidHex == tidHex && $0.value.complete }).max(by: { $0.value.seq < $1.value.seq }) else { return nil }
        transfers.removeValue(forKey: entry.key)
        let tr = entry.value
        var out = Data(capacity: Int(tr.desc.size))
        for i in 0..<tr.totalChunks {
            guard let part = tr.chunks[i] else { return nil }
            out.append(part.1)
        }
        return out
    }

    public func handleFrame(fromPeer: String, raw: Data) -> ([Data], String?) {
        guard !fromPeer.isEmpty, fromPeer != selfPeer else { return ([], nil) }
        guard let f = BlobCodec.decodeAp2f(raw), f.targetPeer == selfPeer else { return ([], nil) }
        let tidHex = f.transferId.map { String(format: "%02x", $0) }.joined()
        let slotKey = "\(fromPeer)|\(tidHex)"
        lock.lock(); defer { lock.unlock() }

        switch f.kind {
        case 1:
            guard let canon = validateBlobDescriptorJson(bytes: f.body, maxSize: maxBlobBytes, allowUrl: false),
                  let desc = try? JSONDecoder().decode(BlobDescriptor.self, from: Data(canon.utf8)) else {
                return ([], nil)
            }
            if let ex = transfers[slotKey] {
                guard !ex.complete else { return ([], nil) }
                let start = ex.nextContiguous()
                var body = writeU32BE(UInt32(start))
                body.append(writeU32BE(UInt32(ex.totalChunks)))
                if let req = try? BlobCodec.encodeAp2f(FfiAp2fFrame(kind: 2, transferId: ex.tid, index: UInt32(start), total: UInt32(ex.totalChunks), targetPeer: fromPeer, body: body)) {
                    return ([req], nil)
                }
                return ([], nil)
            }
            evictForPeerLocked(fromPeer)
            guard let root = pinBase64UrlDecode(desc.merkle_root), root.count == 32 else { return ([], nil) }
            let total = desc.size == 0 ? 1 : Int((desc.size + UInt64(desc.chunk_size) - 1) / UInt64(desc.chunk_size))
            seq &+= 1
            transfers[slotKey] = IncomingTransfer(fromPeer: fromPeer, tidHex: tidHex, tid: f.transferId, desc: desc, expectedRoot: root, totalChunks: total, seq: seq)
            var body = writeU32BE(0)
            body.append(writeU32BE(UInt32(total)))
            if let req = try? BlobCodec.encodeAp2f(FfiAp2fFrame(kind: 2, transferId: f.transferId, index: 0, total: UInt32(total), targetPeer: fromPeer, body: body)) {
                return ([req], nil)
            }
            return ([], nil)
        case 3:
            guard var tr = transfers[slotKey], !tr.complete, Int(f.index) < tr.totalChunks, f.body.count >= 2 else {
                return ([], nil)
            }
            let b0 = f.body[f.body.startIndex]
            let b1 = f.body[f.body.index(after: f.body.startIndex)]
            let plen = (Int(b0) << 8) | Int(b1)
            guard f.body.count >= 2 + plen else { return ([], nil) }
            let pStart = f.body.index(f.body.startIndex, offsetBy: 2)
            let pEnd = f.body.index(pStart, offsetBy: plen)
            let proof = f.body[pStart..<pEnd]
            let ct = f.body[pEnd..<f.body.endIndex]
            guard BlobCodec.verifyMerkleProof(leaf: ct, proof: proof, expectedRoot: tr.expectedRoot) else { return ([], nil) }
            guard let ptData = (try? decryptBlobChunk(keyB64url: tr.desc.key, chunkSize: tr.desc.chunk_size, totalSize: tr.desc.size, index: f.index, isLast: Int(f.index) + 1 == tr.totalChunks, ciphertext: ct)) ?? nil else { return ([], nil) }
            if tr.chunks[Int(f.index)] == nil {
                guard let cid = try? BlobCodec.cidToBase32(BlobCodec.cidRaw(Data(ct))) else { return ([], nil) }
                tr.chunks[Int(f.index)] = (cid, ptData)
            }
            let nxt = tr.nextContiguous()
            var doneId: String? = nil
            if nxt == tr.totalChunks {
                let cids = (0..<tr.totalChunks).compactMap { tr.chunks[$0]?.0 }
                let expectedCid = try? canonicalManifestCid(chunkSize: tr.desc.chunk_size, totalSize: tr.desc.size, merkleRootB64url: tr.desc.merkle_root, chunkCids: cids)
                guard cids.count == tr.totalChunks, expectedCid == tr.desc.cid else {
                    transfers.removeValue(forKey: slotKey)
                    return ([], nil)
                }
                tr.complete = true
                doneId = tidHex
            }
            transfers[slotKey] = tr
            let ackBody = writeU32BE(UInt32(nxt))
            if let ack = try? BlobCodec.encodeAp2f(FfiAp2fFrame(kind: 4, transferId: tr.tid, index: UInt32(nxt), total: UInt32(tr.totalChunks), targetPeer: fromPeer, body: ackBody)) {
                return ([ack], doneId)
            }
            return ([], doneId)
        case 6:
            transfers.removeValue(forKey: slotKey)
            return ([], nil)
        default:
            return ([], nil)
        }
    }
}
