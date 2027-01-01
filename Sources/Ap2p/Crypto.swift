import Foundation
import Ap2pFfi

public final class NamespaceConfig: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    let raw: FfiNamespaceConfig

    public init(namespace: String, channelLabel: String? = nil, storagePrefix: String? = nil) throws {
        do {
            self.raw = try FfiNamespaceConfig(namespace: namespace, channelLabel: channelLabel, storagePrefix: storagePrefix)
        } catch {
            throw mapFfiError(error)
        }
    }

    public func namespace() throws -> String {
        do { return try raw.namespace() } catch { throw mapFfiError(error) }
    }

    public func channelLabel() throws -> String {
        do { return try raw.channelLabel() } catch { throw mapFfiError(error) }
    }

    public func storagePrefix() throws -> String {
        do { return try raw.storagePrefix() } catch { throw mapFfiError(error) }
    }

    public func dispose() { raw.dispose() }
    public var description: String { raw.redactedString() }
    public var debugDescription: String { raw.redactedString() }
}

public final class RoomSecret: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    let raw: FfiRoomSecret

    init(raw: FfiRoomSecret) {
        self.raw = raw
    }

    public static func generate() throws -> RoomSecret {
        do { return RoomSecret(raw: try FfiRoomSecret.generate()) } catch { throw mapFfiError(error) }
    }

    public static func fromBytes(_ bytes: Data) throws -> RoomSecret {
        do { return RoomSecret(raw: try FfiRoomSecret.fromBytes(bytes: bytes)) } catch { throw mapFfiError(error) }
    }

    public static func fromBase64Url(_ s: String) throws -> RoomSecret {
        do { return RoomSecret(raw: try FfiRoomSecret.fromB64url(s: s)) } catch { throw mapFfiError(error) }
    }

    public func toBase64Url() throws -> String {
        do { return try raw.toB64url() } catch { throw mapFfiError(error) }
    }

    public func asBytes() throws -> Data {
        do { return try raw.asBytes() } catch { throw mapFfiError(error) }
    }

    public func dispose() { raw.dispose() }
    public var isDisposed: Bool { raw.isDisposed() }
    public var description: String { raw.redactedString() }
    public var debugDescription: String { raw.redactedString() }
}

public final class HybridIdentity: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    let raw: FfiHybridIdentity

    init(raw: FfiHybridIdentity) { self.raw = raw }

    public static func generate(config: NamespaceConfig) throws -> HybridIdentity {
        do { return HybridIdentity(raw: try FfiHybridIdentity.generate(cfg: config.raw)) } catch { throw mapFfiError(error) }
    }

    public static func fromSeed(_ seed: Data, config: NamespaceConfig) throws -> HybridIdentity {
        do { return HybridIdentity(raw: try FfiHybridIdentity.fromSeed(seed: seed, cfg: config.raw)) } catch { throw mapFfiError(error) }
    }

    public static func fromSeedBase64Url(_ seedB64url: String, config: NamespaceConfig) throws -> HybridIdentity {
        do { return HybridIdentity(raw: try FfiHybridIdentity.fromSeedB64url(seedB64url: seedB64url, cfg: config.raw)) } catch { throw mapFfiError(error) }
    }

    /// Imports pre-existing raw 32-byte Ed25519 and ML-DSA-65 private key seeds directly
    /// without HKDF derivation, preserving legacy public keys and fingerprints byte-for-byte.
    public static func fromKeySeeds(edSeed: Data, mldsaSeed: Data) throws -> HybridIdentity {
        do { return HybridIdentity(raw: try FfiHybridIdentity.fromKeySeeds(edSeed: edSeed, mldsaSeed: mldsaSeed)) } catch { throw mapFfiError(error) }
    }

    /// Imports pre-existing base64url-encoded 32-byte Ed25519 and ML-DSA-65 private key seeds.
    public static func fromKeySeedsBase64Url(edSeedBase64Url: String, mldsaSeedBase64Url: String) throws -> HybridIdentity {
        do {
            return HybridIdentity(raw: try FfiHybridIdentity.fromKeySeedsB64url(
                edSeedB64url: edSeedBase64Url,
                mldsaSeedB64url: mldsaSeedBase64Url
            ))
        } catch {
            throw mapFfiError(error)
        }
    }

    public func edPub() throws -> Data {
        do { return try raw.edPub() } catch { throw mapFfiError(error) }
    }

    public func mldsaPub() throws -> Data {
        do { return try raw.mldsaPub() } catch { throw mapFfiError(error) }
    }

    public func fingerprint() throws -> Fingerprint {
        do {
            let s = try raw.fingerprintJson()
            return try JSONDecoder().decode(Fingerprint.self, from: Data(s.utf8))
        } catch {
            throw mapFfiError(error)
        }
    }

    public func assertForRoom(config: NamespaceConfig, roomId: String, peerId: String, rkB64url: String = "") throws -> String {
        do { return try raw.assertForRoom(cfg: config.raw, roomId: roomId, peerId: peerId, rkB64url: rkB64url) } catch { throw mapFfiError(error) }
    }

    public func withDelegationJSON(config: NamespaceConfig, certJSON: String) throws -> HybridIdentity {
        do { return HybridIdentity(raw: try raw.withDelegationJson(cfg: config.raw, certJson: certJSON)) } catch { throw mapFfiError(error) }
    }

    public func delegationJSON() throws -> String? {
        do { return try raw.delegationJson() } catch { throw mapFfiError(error) }
    }

    public func effectiveFingerprint() throws -> Fingerprint {
        do {
            let s = try raw.effectiveFingerprintJson()
            return try JSONDecoder().decode(Fingerprint.self, from: Data(s.utf8))
        } catch {
            throw mapFfiError(error)
        }
    }

    public func createDeviceLinkRequestJSON(config: NamespaceConfig, deviceLabel: String) throws -> String {
        do { return try raw.createDeviceLinkRequestJson(cfg: config.raw, deviceLabel: deviceLabel) } catch { throw mapFfiError(error) }
    }

    public func issueDelegationCertJSON(
        config: NamespaceConfig,
        reqJSON: String,
        serial: UInt64,
        issuedAt: UInt64,
        expiresAt: UInt64,
        capabilities: UInt32 = CAP_ALL
    ) throws -> String {
        do {
            return try raw.issueDelegationCertJson(
                cfg: config.raw,
                reqJson: reqJSON,
                serial: serial,
                issuedAt: issuedAt,
                expiresAt: expiresAt,
                capabilities: capabilities
            )
        } catch {
            throw mapFfiError(error)
        }
    }

    public func issueRevocationTombstoneJSON(
        config: NamespaceConfig,
        revSeq: UInt64,
        issuedAt: UInt64,
        revokedDeviceHex: String? = nil,
        revokedSerial: UInt64? = nil,
        minValidSerial: UInt64 = 1
    ) throws -> String {
        do {
            return try raw.issueRevocationTombstoneJson(
                cfg: config.raw,
                revSeq: revSeq,
                issuedAt: issuedAt,
                revokedDeviceHex: revokedDeviceHex,
                revokedSerial: revokedSerial,
                minValidSerial: minValidSerial
            )
        } catch {
            throw mapFfiError(error)
        }
    }

    public func dispose() { raw.dispose() }
    public var isDisposed: Bool { raw.isDisposed() }
    public var description: String { raw.redactedString() }
    public var debugDescription: String { raw.redactedString() }
}

public final class PrivateBundle: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    let raw: FfiPrivateBundle

    init(raw: FfiPrivateBundle) { self.raw = raw }

    public static func generate() -> PrivateBundle {
        PrivateBundle(raw: FfiPrivateBundle.generate())
    }

    public static func fromSeeds(kx: Data, xw: Data, mk: Data) throws -> PrivateBundle {
        do { return PrivateBundle(raw: try FfiPrivateBundle.fromSeeds(kx: kx, xw: xw, mk: mk)) } catch { throw mapFfiError(error) }
    }

    public func publicBundleJSON(bundleIdJSON: String? = nil) throws -> String {
        do { return try raw.publicBundleJson(bundleIdJson: bundleIdJSON) } catch { throw mapFfiError(error) }
    }

    public func publicBundleBase64Url(bundleIdJSON: String? = nil) throws -> String {
        do { return try raw.publicBundleB64url(bundleIdJson: bundleIdJSON) } catch { throw mapFfiError(error) }
    }

    public func sign(with identity: HybridIdentity, config: NamespaceConfig) throws -> String {
        do { return try raw.signWithIdentity(identity: identity.raw, cfg: config.raw) } catch { throw mapFfiError(error) }
    }

    public func dispose() { raw.dispose() }
    public var isDisposed: Bool { raw.isDisposed() }
    public var description: String { raw.redactedString() }
    public var debugDescription: String { raw.redactedString() }
}

public final class SealedStateGuard: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    let raw: FfiSealedStateGuard

    init(raw: FfiSealedStateGuard) { self.raw = raw }

    public init() {
        self.raw = FfiSealedStateGuard()
    }

    public static func forSlot(_ slot: String) -> SealedStateGuard {
        SealedStateGuard(raw: FfiSealedStateGuard.forSlot(slot: slot))
    }

    public static func withExpected(generation: UInt64, saveToken: Data) throws -> SealedStateGuard {
        do { return SealedStateGuard(raw: try FfiSealedStateGuard.withExpected(generation: generation, saveToken: saveToken)) } catch { throw mapFfiError(error) }
    }

    public func setSlot(_ slot: String) throws {
        do { try raw.setSlot(slot: slot) } catch { throw mapFfiError(error) }
    }

    public func slot() throws -> String? {
        do { return try raw.slot() } catch { throw mapFfiError(error) }
    }

    public func lastGeneration() throws -> UInt64? {
        do { return try raw.lastGeneration() } catch { throw mapFfiError(error) }
    }

    public func lastSaveToken() throws -> Data? {
        do { return try raw.lastSaveToken() } catch { throw mapFfiError(error) }
    }

    public func dispose() { raw.dispose() }
    public var description: String { raw.redactedString() }
    public var debugDescription: String { raw.redactedString() }
}

public struct SealedExport: Codable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let blob: Data
    public let generation: UInt64
    public let saveToken: Data

    enum CodingKeys: String, CodingKey {
        case blobB64 = "blob_b64"
        case generation
        case saveTokenB64 = "save_token_b64"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let b64 = try c.decode(String.self, forKey: .blobB64)
        let t64 = try c.decode(String.self, forKey: .saveTokenB64)
        guard let blob = Data(base64Encoded: b64), let tok = Data(base64Encoded: t64) else {
            throw Ap2pError.crypto("invalid base64 in sealed export")
        }
        self.blob = blob
        self.generation = try c.decode(UInt64.self, forKey: .generation)
        self.saveToken = tok
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(blob.base64EncodedString(), forKey: .blobB64)
        try c.encode(generation, forKey: .generation)
        try c.encode(saveToken.base64EncodedString(), forKey: .saveTokenB64)
    }

    public var description: String { "<redacted>" }
    public var debugDescription: String { "<redacted>" }
}

public final class RevocationStore: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    let raw: FfiRevocationStore

    init(raw: FfiRevocationStore) { self.raw = raw }

    public init() {
        self.raw = FfiRevocationStore()
    }

    public static func fromJSON(config: NamespaceConfig, storeJSON: String) throws -> RevocationStore {
        do { return RevocationStore(raw: try FfiRevocationStore.fromJson(cfg: config.raw, storeJson: storeJSON)) } catch { throw mapFfiError(error) }
    }

    public func toJSON() throws -> String {
        do { return try raw.toJson() } catch { throw mapFfiError(error) }
    }

    public func pinRoot(_ rootFpHex: String) throws {
        do { try raw.pinRoot(rootFpHex: rootFpHex) } catch { throw mapFfiError(error) }
    }

    public func unpinRoot(_ rootFpHex: String) throws {
        do { try raw.unpinRoot(rootFpHex: rootFpHex) } catch { throw mapFfiError(error) }
    }

    public func isPinned(_ rootFpHex: String) throws -> Bool {
        do { return try raw.isPinned(rootFpHex: rootFpHex) } catch { throw mapFfiError(error) }
    }

    public func ingestJSON(config: NamespaceConfig, tombstoneJSON: String) throws -> Bool {
        do { return try raw.ingestJson(cfg: config.raw, tombstoneJson: tombstoneJSON) } catch { throw mapFfiError(error) }
    }

    public func ingestTrackedJSON(config: NamespaceConfig, tombstoneJSON: String) throws -> Bool {
        do { return try raw.ingestTrackedJson(cfg: config.raw, tombstoneJson: tombstoneJSON) } catch { throw mapFfiError(error) }
    }

    public func observeRoot(_ rootFpHex: String) throws {
        do { try raw.observeRoot(rootFpHex: rootFpHex) } catch { throw mapFfiError(error) }
    }

    public func isCertRevokedJSON(config: NamespaceConfig, certJSON: String) throws -> Bool {
        do { return try raw.isCertRevokedJson(cfg: config.raw, certJson: certJSON) } catch { throw mapFfiError(error) }
    }

    public func generation() throws -> UInt64 {
        do { return try raw.generation() } catch { throw mapFfiError(error) }
    }

    public func minValidSerial(_ rootFpHex: String) throws -> UInt64 {
        do { return try raw.minValidSerial(rootFpHex: rootFpHex) } catch { throw mapFfiError(error) }
    }

    public func dispose() { raw.dispose() }
    public var isDisposed: Bool { raw.isDisposed() }
    public var description: String { raw.redactedString() }
    public var debugDescription: String { raw.redactedString() }
}

public final class Session: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    let raw: FfiSession
    private let boundRevocations: RevocationStore?

    init(raw: FfiSession, revocations: RevocationStore? = nil) {
        self.raw = raw
        self.boundRevocations = revocations
    }

    public static func begin(
        config: NamespaceConfig,
        me: PrivateBundle,
        theirBundleJSON: String,
        context: String,
        myIdJSON: String? = nil,
        nowUnixS: UInt64? = nil,
        revocations: RevocationStore? = nil
    ) throws -> Session {
        let effNow = nowUnixS ?? UInt64(max(0, Date().timeIntervalSince1970))
        do {
            return Session(raw: try FfiSession.beginAt(
                cfg: config.raw,
                me: me.raw,
                myIdJson: myIdJSON,
                theirBundleJson: theirBundleJSON,
                context: context,
                nowUnixS: effNow,
                revocations: revocations?.raw
            ), revocations: revocations)
        } catch {
            throw mapFfiError(error)
        }
    }

    public static func accept(
        config: NamespaceConfig,
        me: PrivateBundle,
        envelope: Data,
        context: String,
        myIdJSON: String? = nil,
        nowUnixS: UInt64? = nil,
        revocations: RevocationStore? = nil
    ) throws -> (session: Session, plaintext: Data)? {
        let effNow = nowUnixS ?? UInt64(max(0, Date().timeIntervalSince1970))
        do {
            guard let res = try ffiSessionAcceptAt(
                cfg: config.raw,
                me: me.raw,
                myIdJson: myIdJSON,
                envelope: envelope,
                context: context,
                nowUnixS: effNow,
                revocations: revocations?.raw
            ) else { return nil }
            defer { res.dispose() }
            let sess = try res.session()
            let pt = try res.takePlaintext()
            return (Session(raw: sess, revocations: revocations), pt)
        } catch {
            throw mapFfiError(error)
        }
    }

    public func prepareResponderTurn() throws {
        do { try raw.prepareResponderTurn() } catch { throw mapFfiError(error) }
    }

    public func canSeal() throws -> Bool {
        do { return try raw.canSeal() } catch { throw mapFfiError(error) }
    }

    public func seal(
        plaintext: Data,
        theirBundleJSON: String? = nil,
        context: String? = nil,
        nowUnixS: UInt64? = nil,
        revocations: RevocationStore? = nil
    ) throws -> Data {
        let effNow = nowUnixS ?? UInt64(max(0, Date().timeIntervalSince1970))
        let effRev = revocations ?? boundRevocations
        do {
            return try raw.sealAt(
                theirBundleJson: theirBundleJSON,
                context: context,
                plaintext: plaintext,
                nowUnixS: effNow,
                revocations: effRev?.raw
            )
        } catch { throw mapFfiError(error) }
    }

    public func open(
        envelope: Data,
        nowUnixS: UInt64? = nil,
        revocations: RevocationStore? = nil
    ) throws -> SessionOpenOutcome {
        let effNow = nowUnixS ?? UInt64(max(0, Date().timeIntervalSince1970))
        let effRev = revocations ?? boundRevocations
        do {
            let s = try raw.openAtJson(envelope: envelope, nowUnixS: effNow, revocations: effRev?.raw)
            let obj = try JSONSerialization.jsonObject(with: Data(s.utf8)) as? [String: Any]
            switch obj?["status"] as? String {
            case "opened":
                guard let b64 = obj?["plaintext_b64"] as? String, let pt = Data(base64Encoded: b64) else {
                    return .drop
                }
                return .opened(pt)
            case "again":
                return .again
            default:
                return .drop
            }
        } catch {
            throw mapFfiError(error)
        }
    }

    public func peerDelegationValid(nowUnixS: UInt64? = nil, revocations: RevocationStore? = nil) throws -> Bool {
        let effNow = nowUnixS ?? UInt64(max(0, Date().timeIntervalSince1970))
        let effRev = revocations ?? boundRevocations
        do {
            return try raw.peerDelegationValid(nowUnixS: effNow, revocations: effRev?.raw)
        } catch { throw mapFfiError(error) }
    }

    public func matchesHeaderTag(envelope: Data) throws -> Bool {
        do { return try raw.matchesHeaderTag(envelope: envelope) } catch { throw mapFfiError(error) }
    }

    public func safetyNumber() throws -> String {
        do { return try raw.safetyNumber() } catch { throw mapFfiError(error) }
    }

    public func safetyNumberGroups() throws -> [String] {
        do {
            let s = try raw.safetyNumberJson()
            return try JSONDecoder().decode([String].self, from: Data(s.utf8))
        } catch {
            throw mapFfiError(error)
        }
    }

    public func peerIdentity() throws -> Fingerprint? {
        do {
            guard let s = try raw.peerIdentityJson() else { return nil }
            return try JSONDecoder().decode(Fingerprint.self, from: Data(s.utf8))
        } catch {
            throw mapFfiError(error)
        }
    }

    public func peerDelegation() throws -> PeerDelegationInfo? {
        do {
            guard let s = try raw.peerDelegationJson() else { return nil }
            return try JSONDecoder().decode(PeerDelegationInfo.self, from: Data(s.utf8))
        } catch {
            throw mapFfiError(error)
        }
    }

    public func sessionHash() throws -> Data {
        do {
            let b64 = try raw.sessionHashB64()
            guard let d = Data(base64Encoded: b64) else { throw Ap2pError.crypto("bad session hash") }
            return d
        } catch {
            throw mapFfiError(error)
        }
    }

    public func exportSealed(storageKey: Data, guard stateGuard: SealedStateGuard) throws -> SealedExport {
        do {
            let s = try raw.exportSealedJson(storageKey: storageKey, guard: stateGuard.raw)
            return try JSONDecoder().decode(SealedExport.self, from: Data(s.utf8))
        } catch {
            throw mapFfiError(error)
        }
    }

    public static func importSealed(
        config: NamespaceConfig,
        storageKey: Data,
        blob: Data,
        expected: SealedStateGuard,
        nowUnixS: UInt64? = nil,
        revocations: RevocationStore? = nil
    ) throws -> (session: Session, guard: SealedStateGuard) {
        let effNow = nowUnixS ?? UInt64(max(0, Date().timeIntervalSince1970))
        do {
            let res = try ffiSessionImportSealedAt(
                cfg: config.raw,
                storageKey: storageKey,
                blob: blob,
                expected: expected.raw,
                nowUnixS: effNow,
                revocations: revocations?.raw
            )
            return (Session(raw: res.session, revocations: revocations), SealedStateGuard(raw: res.guard))
        } catch {
            throw mapFfiError(error)
        }
    }

    public func dispose() { raw.dispose() }
    public var isDisposed: Bool { raw.isDisposed() }
    public var description: String { raw.redactedString() }
    public var debugDescription: String { raw.redactedString() }
}

public func verifyIdentityAssertion(
    config: NamespaceConfig,
    roomId: String,
    peerId: String,
    rkB64url: String,
    assertionJSON: String,
    nowUnixS: UInt64? = nil,
    revocations: RevocationStore? = nil
) throws -> Fingerprint? {
    try verifyIdentityAssertionAt(
        config: config,
        roomId: roomId,
        peerId: peerId,
        rkB64url: rkB64url,
        assertionJSON: assertionJSON,
        nowUnixS: nowUnixS,
        revocations: revocations
    )?.identity
}

public func verifyIdentityAssertionAt(
    config: NamespaceConfig,
    roomId: String,
    peerId: String,
    rkB64url: String,
    assertionJSON: String,
    nowUnixS: UInt64? = nil,
    revocations: RevocationStore? = nil
) throws -> (identity: Fingerprint, delegation: PeerDelegationInfo?)? {
    let effNow = nowUnixS ?? UInt64(max(0, Date().timeIntervalSince1970))
    do {
        guard let s = try ffiVerifyIdentityAssertionAtJson(
            cfg: config.raw,
            roomId: roomId,
            peerId: peerId,
            rkB64url: rkB64url,
            assertionJson: assertionJSON,
            nowUnixS: effNow,
            revocations: revocations?.raw
        ) else { return nil }
        struct Wrapper: Decodable {
            let identity: Fingerprint
            let delegation: PeerDelegationInfo?
        }
        let w = try JSONDecoder().decode(Wrapper.self, from: Data(s.utf8))
        return (w.identity, w.delegation)
    } catch {
        throw mapFfiError(error)
    }
}

public func pairingSafetyNumber(
    config: NamespaceConfig,
    rootEdPub: Data,
    rootMldsaPub: Data,
    reqJSON: String
) throws -> [String] {
    do {
        let s = try ffiPairingSafetyNumberJson(
            cfg: config.raw,
            rootEdPub: rootEdPub,
            rootMldsaPub: rootMldsaPub,
            reqJson: reqJSON
        )
        return try JSONDecoder().decode([String].self, from: Data(s.utf8))
    } catch {
        throw mapFfiError(error)
    }
}

public func delegationCertHash(config: NamespaceConfig, certJSON: String) throws -> Data? {
    do {
        guard let b64 = try ffiDelegationCertHashB64(cfg: config.raw, certJson: certJSON) else { return nil }
        return Data(base64Encoded: b64)
    } catch {
        throw mapFfiError(error)
    }
}

public func verifyDelegationCert(
    config: NamespaceConfig,
    certJSON: String,
    requiredCap: UInt32 = CAP_ROOM,
    nowUnixS: UInt64? = nil,
    revocations: RevocationStore? = nil
) throws -> PeerDelegationInfo? {
    let effNow = nowUnixS ?? UInt64(max(0, Date().timeIntervalSince1970))
    do {
        guard let s = try ffiVerifyDelegationCertJson(
            cfg: config.raw,
            certJson: certJSON,
            requiredCap: requiredCap,
            nowUnixS: effNow,
            revocations: revocations?.raw
        ) else { return nil }
        return try JSONDecoder().decode(PeerDelegationInfo.self, from: Data(s.utf8))
    } catch {
        throw mapFfiError(error)
    }
}

public func verifyRevocationTombstone(
    config: NamespaceConfig,
    tombstoneJSON: String
) throws -> Fingerprint? {
    do {
        guard let s = try ffiVerifyRevocationTombstoneJson(cfg: config.raw, tombstoneJson: tombstoneJSON) else { return nil }
        return try JSONDecoder().decode(Fingerprint.self, from: Data(s.utf8))
    } catch {
        throw mapFfiError(error)
    }
}

public func generatePeerId() -> String { ffiGeneratePeerId() }
public func isValidPeerId(_ id: String) -> Bool { ffiIsValidPeerId(peerId: id) }
public func parsePublicBundleBase64Url(_ b64url: String) -> String? { ffiParsePublicBundleB64url(b64url: b64url) }
public func scrubIceCandidate(_ candidate: String, allowDirect: Bool) -> String? {
    ffiScrubIceCandidate(candidate: candidate, allowDirect: allowDirect)
}
public func sanitizeAndValidateSdp(_ sdp: String, allowDirect: Bool) -> String? {
    ffiSanitizeAndValidateSdp(sdp: sdp, allowDirect: allowDirect)
}
public func deriveRoomId(secret: RoomSecret, config: NamespaceConfig) throws -> String {
    do { return try ffiDeriveRoomId(secret: secret.raw, cfg: config.raw) } catch { throw mapFfiError(error) }
}

// MARK: - Real-time SFrame media (RFC 9605 AES_256_GCM_SHA512_128)

public struct SFrameKidParts: Sendable, Equatable {
    public let epoch: Data
    public let ratchetStep: UInt32
    public let streamSlot: UInt8
}

public struct SFrameHeader: Sendable, Equatable {
    public let kidHex: String
    public let ctrHex: String
    public let encodedLen: UInt32
}

public struct DerivedSFrameKey: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let kidHex: String
    public let key: Data
    public let salt: Data
    public var description: String { "DerivedSFrameKey(kid: \(kidHex), key: <redacted>)" }
    public var debugDescription: String { description }
}

public struct MediaRtcPolicy: Sendable, Equatable {
    public let allowed: Bool
    public let relayOnly: Bool
}

public func sframeMakeKid(epoch: Data, ratchetStep: UInt32, streamSlot: UInt8) throws -> String {
    do { return try ffiSframeMakeKid(epoch: epoch, ratchetStep: ratchetStep, streamSlot: streamSlot) }
    catch { throw mapFfiError(error) }
}

public func sframeSplitKid(kidHex: String) throws -> SFrameKidParts {
    do {
        let p = try ffiSframeSplitKid(kidHex: kidHex)
        return SFrameKidParts(epoch: p.epoch, ratchetStep: p.ratchetStep, streamSlot: p.streamSlot)
    } catch { throw mapFfiError(error) }
}

public func sframeEncodeHeader(kidHex: String, ctrHex: String) throws -> Data {
    do { return try ffiSframeEncodeHeader(kidHex: kidHex, ctrHex: ctrHex) }
    catch { throw mapFfiError(error) }
}

public func sframeDecodeHeader(_ bytes: Data) -> SFrameHeader? {
    guard let h = ffiSframeDecodeHeader(bytes: bytes) else { return nil }
    return SFrameHeader(kidHex: h.kidHex, ctrHex: h.ctrHex, encodedLen: h.encodedLen)
}

public final class MediaEpochKey: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    let raw: FfiMediaEpochKey
    init(_ raw: FfiMediaEpochKey) { self.raw = raw }
    deinit { raw.dispose() }

    public func epoch() throws -> Data {
        do { return try raw.epoch() } catch { throw mapFfiError(error) }
    }
    public func gen() throws -> UInt64 {
        do { return try raw.gen() } catch { throw mapFfiError(error) }
    }
    public func senderPeerId() throws -> String {
        do { return try raw.senderPeerId() } catch { throw mapFfiError(error) }
    }
    public func deriveStepKey(ratchetStep: UInt32, streamSlot: UInt8) throws -> DerivedSFrameKey {
        do {
            let d = try raw.deriveStepKey(ratchetStep: ratchetStep, streamSlot: streamSlot)
            return DerivedSFrameKey(kidHex: d.kidHex, key: d.key, salt: d.salt)
        } catch { throw mapFfiError(error) }
    }
    public func dispose() { raw.dispose() }
    public var description: String { "<redacted>" }
    public var debugDescription: String { "<redacted>" }
}

public final class SFrameSender: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    let raw: FfiSFrameSender
    public init(epochKey: MediaEpochKey? = nil, streamSlot: UInt8) throws {
        do {
            if let k = epochKey {
                self.raw = try FfiSFrameSender(epochKey: k.raw, streamSlot: streamSlot)
            } else {
                self.raw = FfiSFrameSender.newEmpty(streamSlot: streamSlot)
            }
        } catch { throw mapFfiError(error) }
    }
    deinit { raw.dispose() }

    public func isActive() throws -> Bool { do { return try raw.isActive() } catch { throw mapFfiError(error) } }
    public func installEpoch(_ epochKey: MediaEpochKey) throws -> String {
        do { return try raw.installEpoch(epochKey: epochKey.raw) } catch { throw mapFfiError(error) }
    }
    public func ratchetForward() throws -> String {
        do { return try raw.ratchetForward() } catch { throw mapFfiError(error) }
    }
    public func clear() throws { do { try raw.clear() } catch { throw mapFfiError(error) } }
    public func seal(frame: Data, metadata: Data = Data(), unencryptedPrefixBytes: UInt32 = 0) throws -> Data {
        do { return try raw.seal(frame: frame, metadata: metadata, unencryptedPrefixBytes: unencryptedPrefixBytes) }
        catch { throw mapFfiError(error) }
    }
    public func dispose() { raw.dispose() }
    public var description: String { "<redacted>" }
    public var debugDescription: String { "<redacted>" }
}

public final class SFrameReceiver: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    let raw: FfiSFrameReceiver
    public init(senderPeerId: String) throws {
        do { self.raw = try FfiSFrameReceiver(senderPeerId: senderPeerId) }
        catch { throw mapFfiError(error) }
    }
    deinit { raw.dispose() }

    public func installEpoch(_ epochKey: MediaEpochKey, nowMs: UInt64 = UInt64(max(0, Date().timeIntervalSince1970 * 1000)), purgePrior: Bool = false) throws -> Bool {
        do { return try raw.installEpoch(epochKey: epochKey.raw, nowMs: nowMs, purgePrior: purgePrior) }
        catch { throw mapFfiError(error) }
    }
    public func purgePriorEpochs() throws { do { try raw.purgePriorEpochs() } catch { throw mapFfiError(error) } }
    public func clear() throws { do { try raw.clear() } catch { throw mapFfiError(error) } }
    public func open(frame: Data, metadata: Data = Data(), unencryptedPrefixBytes: UInt32 = 0, nowMs: UInt64 = UInt64(max(0, Date().timeIntervalSince1970 * 1000))) throws -> Data? {
        do { return try raw.open(nowMs: nowMs, frame: frame, metadata: metadata, unencryptedPrefixBytes: unencryptedPrefixBytes) }
        catch { throw mapFfiError(error) }
    }
    public func dispose() { raw.dispose() }
    public var description: String { "<redacted>" }
    public var debugDescription: String { "<redacted>" }
}
