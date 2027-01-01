import Foundation
import CryptoKit
import Ap2pFfi

public enum Ap2pError: Error, CustomStringConvertible, Sendable {
    case invalidArgument(String)
    case crypto(String)
    case peerNotFound(String)
    case disposed
    case custody(String)
    case transport(String)
    case http(Int, String)

    public var description: String {
        switch self {
        case .invalidArgument(let m): return "invalid argument: \(m)"
        case .crypto(let m): return "crypto error: \(m)"
        case .peerNotFound(let p): return "peer not found: \(p)"
        case .disposed: return "handle disposed"
        case .custody(let m): return "custody error: \(m)"
        case .transport(let m): return "transport error: \(m)"
        case .http(let code, let m): return "http \(code): \(m)"
        }
    }
}

public enum IpPrivacyMode: String, Sendable {
    case wsOnly = "ws_only"
    case turnOnly = "turn_only"
    case trustedDirect = "trusted_direct"
    case direct = "direct"
}

public enum MailboxRotation: Sendable {
    case dailyUtc(lookbackDays: UInt32 = 7)
    case `static`

    var mode: String {
        switch self {
        case .dailyUtc: return "daily_utc"
        case .static: return "static"
        }
    }

    var lookbackDays: UInt32 {
        switch self {
        case .dailyUtc(let d): return d
        case .static: return 0
        }
    }
}

public struct ProxyConfig: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let url: String
    public init(url: String) {
        self.url = url
    }
    public var description: String { "ProxyConfig(<redacted>)" }
    public var debugDescription: String { "ProxyConfig(<redacted>)" }
}

public let CAP_ROOM: UInt32 = 0x01
public let CAP_SESSION: UInt32 = 0x02
public let CAP_MAILBOX: UInt32 = 0x04
public let CAP_ALL: UInt32 = CAP_ROOM | CAP_SESSION | CAP_MAILBOX

public struct PeerPublicKeys: Codable, Equatable, Sendable {
    public let ed25519: Data
    public let mldsa65: Data
    public let rootEd25519: Data?
    public let rootMldsa65: Data?
    public let ed25519Base64Url: String
    public let mldsa65Base64Url: String
    public let rootEd25519Base64Url: String?
    public let rootMldsa65Base64Url: String?

    public var effectiveEd25519: Data { rootEd25519 ?? ed25519 }
    public var effectiveMldsa65: Data { rootMldsa65 ?? mldsa65 }

    enum CodingKeys: String, CodingKey {
        case edPub = "ed_pub"
        case mldsaPub = "mldsa_pub"
        case rootEdPub = "root_ed_pub"
        case rootMldsaPub = "root_mldsa_pub"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let edStr = try c.decode(String.self, forKey: .edPub)
        let mlStr = try c.decode(String.self, forKey: .mldsaPub)
        guard let ed = base64UrlDecode(edStr), let ml = base64UrlDecode(mlStr) else {
            throw Ap2pError.crypto("invalid base64url in peer public keys")
        }
        self.ed25519Base64Url = edStr
        self.mldsa65Base64Url = mlStr
        self.ed25519 = ed
        self.mldsa65 = ml
        let rEdStr = try c.decodeIfPresent(String.self, forKey: .rootEdPub)
        let rMlStr = try c.decodeIfPresent(String.self, forKey: .rootMldsaPub)
        self.rootEd25519Base64Url = rEdStr
        self.rootMldsa65Base64Url = rMlStr
        self.rootEd25519 = rEdStr.flatMap { base64UrlDecode($0) }
        self.rootMldsa65 = rMlStr.flatMap { base64UrlDecode($0) }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(ed25519Base64Url, forKey: .edPub)
        try c.encode(mldsa65Base64Url, forKey: .mldsaPub)
        try c.encodeIfPresent(rootEd25519Base64Url, forKey: .rootEdPub)
        try c.encodeIfPresent(rootMldsa65Base64Url, forKey: .rootMldsaPub)
    }
}

public struct PeerIdentityInfo: Equatable, Sendable {
    public let fingerprint: Fingerprint
    public let publicKeys: PeerPublicKeys
    public let delegation: PeerDelegationInfo?

    public init(fingerprint: Fingerprint, publicKeys: PeerPublicKeys, delegation: PeerDelegationInfo? = nil) {
        self.fingerprint = fingerprint
        self.publicKeys = publicKeys
        self.delegation = delegation
    }
}

public enum PeerTransport: String, Codable, Equatable, Sendable {
    case signaling = "signaling"
    case relayedRtc = "relayed_rtc"
    case directRtc = "direct_rtc"

    public var isWebRtc: Bool { self != .signaling }
    public var isDirect: Bool { self == .directRtc }
}

public enum RoomConnectionStatus: Equatable, Sendable {
    case connecting
    case joined(activeEndpoints: Int, totalEndpoints: Int)
    case reconnecting(attempt: Int)
    case closed(reason: String)
}

public struct Fingerprint: Codable, Equatable, Sendable {
    public let hex: String
    public let emoji: String
    public init(hex: String, emoji: String) {
        self.hex = hex
        self.emoji = emoji
    }
}

public struct PeerDelegationInfo: Codable, Equatable, Sendable {
    public let root: Fingerprint
    public let device: Fingerprint
    public let deviceLabel: String
    public let serial: UInt64
    public let issuedAt: UInt64
    public let expiresAt: UInt64
    public let capabilities: UInt32

    enum CodingKeys: String, CodingKey {
        case root
        case device
        case deviceLabel = "device_label"
        case serial
        case issuedAt = "issued_at"
        case expiresAt = "expires_at"
        case capabilities
    }

    public init(
        root: Fingerprint,
        device: Fingerprint,
        deviceLabel: String,
        serial: UInt64,
        issuedAt: UInt64,
        expiresAt: UInt64,
        capabilities: UInt32
    ) {
        self.root = root
        self.device = device
        self.deviceLabel = deviceLabel
        self.serial = serial
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.capabilities = capabilities
    }
}

public enum SessionOpenOutcome: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    case opened(Data)
    case again
    case drop

    public var description: String {
        switch self {
        case .opened: return "SessionOpenOutcome.opened(<redacted>)"
        case .again: return "SessionOpenOutcome.again"
        case .drop: return "SessionOpenOutcome.drop"
        }
    }

    public var debugDescription: String { description }
}

public struct IceCandidatePayload: Sendable {
    public let candidate: String
    public let sdpMid: String?
    public let sdpMLineIndex: UInt32?
    public init(candidate: String, sdpMid: String? = nil, sdpMLineIndex: UInt32? = nil) {
        self.candidate = candidate
        self.sdpMid = sdpMid
        self.sdpMLineIndex = sdpMLineIndex
    }
}

public enum RoomEvent: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    case peerVerified(peerId: String, identity: Fingerprint?, publicKeys: PeerPublicKeys? = nil, delegation: PeerDelegationInfo? = nil)
    case peerTransportChanged(peerId: String, transport: PeerTransport)
    case connectionStatus(RoomConnectionStatus)
    case relayError(code: String, message: String?, endpointIndex: Int)
    case identityRevoked(root: Fingerprint, tombstoneJSON: String)
    case selfDelegationInvalid(reason: String)
    case peerLeft(peerId: String)
    case message(from: String, payloadJSON: String)
    case binary(from: String, data: Data)
    case assemblyDropped(from: String, id: String, reason: String)
    case directPolicyChanged(peerId: String, allowDirect: Bool)
    case mediaEpochChanged(peerId: String, epoch: String, gen: UInt64, purgePrior: Bool)
    case mediaSignal(from: String, payloadJSON: String)
    case eventsDropped(count: Int)
    case wsClosed

    public var description: String {
        switch self {
        case .peerVerified(let p, _, _, _): return "RoomEvent.peerVerified(peerId: \(p), identity: <redacted>)"
        case .peerTransportChanged(let p, let t): return "RoomEvent.peerTransportChanged(peerId: \(p), transport: \(t.rawValue))"
        case .connectionStatus(let s): return "RoomEvent.connectionStatus(\(s))"
        case .relayError(let c, _, let idx): return "RoomEvent.relayError(code: \(c), endpointIndex: \(idx))"
        case .identityRevoked: return "RoomEvent.identityRevoked(root: <redacted>, tombstone: <redacted>)"
        case .selfDelegationInvalid(let r): return "RoomEvent.selfDelegationInvalid(reason: \(r))"
        case .peerLeft(let p): return "RoomEvent.peerLeft(peerId: \(p))"
        case .message(let f, _): return "RoomEvent.message(from: \(f), payloadJSON: <redacted>)"
        case .binary(let f, _): return "RoomEvent.binary(from: \(f), data: <redacted>)"
        case .assemblyDropped(let f, let id, let r): return "RoomEvent.assemblyDropped(from: \(f), id: \(id), reason: \(r))"
        case .directPolicyChanged(let p, let a): return "RoomEvent.directPolicyChanged(peerId: \(p), allowDirect: \(a))"
        case .mediaEpochChanged(let p, _, let g, let pp): return "RoomEvent.mediaEpochChanged(peerId: \(p), gen: \(g), purgePrior: \(pp))"
        case .mediaSignal(let f, _): return "RoomEvent.mediaSignal(from: \(f), payloadJSON: <redacted>)"
        case .eventsDropped(let c): return "RoomEvent.eventsDropped(count: \(c))"
        case .wsClosed: return "RoomEvent.wsClosed"
        }
    }

    public var debugDescription: String { description }
}

func mapFfiError(_ err: Error) -> Ap2pError {
    if let fe = err as? FfiError {
        switch fe {
        case .InvalidArgument(let msg): return .invalidArgument(msg)
        case .Crypto(let msg): return .crypto(msg)
        case .PeerNotFound(let peerId): return .peerNotFound(peerId)
        case .Disposed: return .disposed
        }
    }
    return .crypto(String(describing: err))
}

func base64UrlEncode(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func base64UrlDecode(_ s: String) -> Data? {
    var str = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    let rem = str.count % 4
    if rem > 0 { str += String(repeating: "=", count: 4 - rem) }
    return Data(base64Encoded: str)
}

func sha256Hex(_ s: String) -> String {
    SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined()
}

func containsControlChars(_ s: String) -> Bool {
    s.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7f }
}

func isValidJSONValue(_ value: Any, depth: Int = 0) -> Bool {
    if depth > 64 { return false }
    if value is NSNull { return true }
    if value is String { return true }
    if let num = value as? NSNumber {
        if CFGetTypeID(num) == CFBooleanGetTypeID() { return true }
        let d = num.doubleValue
        return d.isFinite
    }
    if let arr = value as? [Any] {
        return arr.allSatisfy { isValidJSONValue($0, depth: depth + 1) }
    }
    if let dict = value as? [String: Any] {
        return dict.allSatisfy { !containsControlChars($0.key) || true ? isValidJSONValue($0.value, depth: depth + 1) : false }
    }
    if value is Bool || value is Int || value is Int8 || value is Int16 || value is Int32 || value is Int64
        || value is UInt || value is UInt8 || value is UInt16 || value is UInt32 || value is UInt64 {
        return true
    }
    if let d = value as? Double { return d.isFinite }
    if let f = value as? Float { return f.isFinite }
    return false
}

/// Crash-safe JSON serializer that supports top-level fragments (string, number, bool, null)
/// without triggering Objective-C NSInvalidArgumentException in JSONSerialization.
func encodeJSONFragment(_ value: Any) throws -> Data {
    guard isValidJSONValue(value) else {
        throw Ap2pError.invalidArgument("unsupported JSON value")
    }
    let wrapped = try JSONSerialization.data(withJSONObject: [value], options: [])
    guard wrapped.count >= 2, wrapped.first == 0x5B, wrapped.last == 0x5D else {
        throw Ap2pError.invalidArgument("JSON encoding failed")
    }
    return wrapped.subdata(in: 1..<(wrapped.count - 1))
}

func encodeURIComponent(_ s: String) -> String {
    var allowed = CharacterSet.alphanumerics
    allowed.insert(charactersIn: "-._~")
    return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
}
