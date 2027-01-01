import Foundation
import Ap2pFfi

public struct InviteData {
    public let secret: RoomSecret
    public let endpoints: [String]
}

public func encodeInviteFragment(secret: RoomSecret, param: String? = nil) throws -> String {
    do { return try ffiEncodeInviteFragment(secret: secret.raw, param: param) } catch { throw mapFfiError(error) }
}

public func encodeMultiInviteFragment(
    secret: RoomSecret,
    endpoints: [String],
    param: String? = nil
) throws -> String {
    do {
        return try ffiEncodeMultiInviteFragment(secret: secret.raw, endpoints: endpoints, param: param)
    } catch {
        throw mapFfiError(error)
    }
}

public func parseInviteFragment(_ fragment: String, param: String? = nil) -> RoomSecret? {
    ffiParseInviteFragment(fragment: fragment, param: param).map(RoomSecret.init(raw:))
}

public func parseMultiInviteFragment(_ fragment: String, param: String? = nil) -> InviteData? {
    guard let raw = ffiParseMultiInviteFragment(fragment: fragment, param: param) else {
        return nil
    }
    defer { raw.dispose() }
    guard let secretRaw = try? raw.takeSecret() else {
        return nil
    }
    return InviteData(secret: RoomSecret(raw: secretRaw), endpoints: raw.endpoints())
}

public func scrubbedUrlWithoutFragment(_ url: String) -> String {
    ffiScrubbedUrlWithoutFragment(url: url)
}
