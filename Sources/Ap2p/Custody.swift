import Foundation
import Security
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

public protocol KeychainBackend: Sendable {
    func get(service: String, account: String) throws -> Data?
    func set(service: String, account: String, data: Data) throws
    /// Adds item only if it does not already exist. Returns true if added, false on duplicate.
    func addExclusive(service: String, account: String, data: Data) throws -> Bool
}

public final class SecurityKeychainBackend: KeychainBackend, @unchecked Sendable {
    public init() {}

    private func baseQuery(service: String, account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    public func get(service: String, account: String) throws -> Data? {
        var query = baseQuery(service: service, account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw Ap2pError.custody("Keychain read failed (OSStatus \(status))")
        }
        return result as? Data
    }

    public func addExclusive(service: String, account: String, data: Data) throws -> Bool {
        var addQuery = baseQuery(service: service, account: account)
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return true
        }
        if addStatus == errSecDuplicateItem {
            return false
        }
        throw Ap2pError.custody("Keychain add failed (OSStatus \(addStatus))")
    }

    public func set(service: String, account: String, data: Data) throws {
        let query = baseQuery(service: service, account: account)
        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, attrs as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        if updateStatus != errSecItemNotFound {
            throw Ap2pError.custody("Keychain update failed (OSStatus \(updateStatus))")
        }
        var addQuery = query
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw Ap2pError.custody("Keychain write failed (OSStatus \(addStatus))")
        }
    }
}

public final class InMemoryKeychainBackend: KeychainBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var store: [String: Data] = [:]

    public init() {}

    public func get(service: String, account: String) throws -> Data? {
        lock.lock(); defer { lock.unlock() }
        return store["\(service):\(account)"]
    }

    public func addExclusive(service: String, account: String, data: Data) throws -> Bool {
        lock.lock(); defer { lock.unlock() }
        let k = "\(service):\(account)"
        if store[k] != nil { return false }
        store[k] = data
        return true
    }

    public func set(service: String, account: String, data: Data) throws {
        lock.lock(); defer { lock.unlock() }
        store["\(service):\(account)"] = data
    }
}

private func randomKey32() throws -> [UInt8] {
    var bytes = [UInt8](repeating: 0, count: 32)
    let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    guard status == errSecSuccess else {
        throw Ap2pError.custody("SecRandomCopyBytes failed")
    }
    return bytes
}

private func bindSlot(guard stateGuard: SealedStateGuard, slot: String) throws {
    if let existing = try stateGuard.slot() {
        guard existing == slot else {
            throw Ap2pError.custody("state guard slot mismatch")
        }
    } else {
        try stateGuard.setSlot(slot)
    }
}

/// Keychain-backed sealed session custody with save-before-send, slot binding, and anti-rollback.
public final class KeychainCustody: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    private let config: NamespaceConfig
    private let service: String
    private let backend: KeychainBackend
    private let lock = NSLock()

    public init(config: NamespaceConfig, backend: KeychainBackend = SecurityKeychainBackend()) throws {
        self.config = config
        self.service = "\(try config.storagePrefix()).ap2p"
        self.backend = backend
    }

    private func loadOrCreateKey() throws -> Data {
        if let existing = try backend.get(service: service, account: "master-key") {
            guard existing.count == 32 else { throw Ap2pError.custody("invalid master key length") }
            return existing
        }
        var fresh = try randomKey32()
        defer { for i in 0..<fresh.count { fresh[i] = 0 } }
        let freshData = Data(fresh)
        if try backend.addExclusive(service: service, account: "master-key", data: freshData) {
            return freshData
        }
        guard let raced = try backend.get(service: service, account: "master-key"), raced.count == 32 else {
            throw Ap2pError.custody("failed to load master key after concurrent create")
        }
        return raced
    }

    public func saveSession(id: String, session: Session, guard stateGuard: SealedStateGuard) throws -> SealedExport {
        guard !id.isEmpty else { throw Ap2pError.invalidArgument("empty session id") }
        lock.lock(); defer { lock.unlock() }
        try bindSlot(guard: stateGuard, slot: "session:\(id)")
        let key = try loadOrCreateKey()
        let exported = try session.exportSealed(storageKey: key, guard: stateGuard)
        try backend.set(service: service, account: "session:\(id)", data: exported.blob)
        return exported
    }

    public func sealAndSave(
        id: String,
        session: Session,
        guard stateGuard: SealedStateGuard,
        plaintext: Data,
        theirBundleJSON: String? = nil,
        context: String? = nil
    ) throws -> Data {
        guard !id.isEmpty else { throw Ap2pError.invalidArgument("empty session id") }
        lock.lock(); defer { lock.unlock() }
        try bindSlot(guard: stateGuard, slot: "session:\(id)")
        let key = try loadOrCreateKey()
        let env = try session.seal(plaintext: plaintext, theirBundleJSON: theirBundleJSON, context: context)
        let exported = try session.exportSealed(storageKey: key, guard: stateGuard)
        try backend.set(service: service, account: "session:\(id)", data: exported.blob)
        return env
    }

    public func loadSession(id: String, expected: SealedStateGuard) throws -> (session: Session, guard: SealedStateGuard) {
        guard !id.isEmpty else { throw Ap2pError.invalidArgument("empty session id") }
        lock.lock(); defer { lock.unlock() }
        try bindSlot(guard: expected, slot: "session:\(id)")
        let key = try loadOrCreateKey()
        guard let blob = try backend.get(service: service, account: "session:\(id)") else {
            throw Ap2pError.custody("missing session blob")
        }
        return try Session.importSealed(config: config, storageKey: key, blob: blob, expected: expected)
    }

    public var description: String { "<redacted>" }
    public var debugDescription: String { "<redacted>" }
    public var customMirror: Mirror { Mirror(self, children: []) }
}

/// `0600` keyfile custody with `0700` dir, `O_NOFOLLOW`, `F_FULLFSYNC`, slot binding, and key zeroing.
public final class FileCustody: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    private let dir: URL
    private let config: NamespaceConfig
    private let keyPath: URL
    private var keyBytes: [UInt8]
    private var closed = false
    private let lock = NSLock()

    public init(directory: URL, config: NamespaceConfig) throws {
        self.dir = directory
        self.config = config
        let prefix = try config.storagePrefix()
        self.keyPath = directory.appendingPathComponent("\(sha256Hex(prefix)).key")

        try Self.ensureSecureDirectory(directory)

        if let existing = try Self.readSecureFileIfExists(keyPath, requireStrictMode: true) {
            guard existing.count == 32 else { throw Ap2pError.custody("invalid keyfile length") }
            self.keyBytes = [UInt8](existing)
        } else {
            let fresh = try randomKey32()
            let created = try Self.createExclusive0600(data: Data(fresh), at: keyPath)
            if created {
                try Self.syncDirectory(directory)
                self.keyBytes = fresh
            } else {
                var wipe = fresh
                for i in 0..<wipe.count { wipe[i] = 0 }
                guard let raced = try Self.readSecureFileIfExists(keyPath, requireStrictMode: true), raced.count == 32 else {
                    throw Ap2pError.custody("failed to read keyfile after concurrent create")
                }
                self.keyBytes = [UInt8](raced)
            }
        }
    }

    deinit {
        close()
    }

    public func close() {
        lock.lock(); defer { lock.unlock() }
        if !closed {
            for i in 0..<keyBytes.count { keyBytes[i] = 0 }
            closed = true
        }
    }

    private static func syncFd(_ fd: Int32) throws {
        #if canImport(Darwin)
        if fcntl(fd, F_FULLFSYNC) == 0 {
            return
        }
        #endif
        if fsync(fd) != 0 {
            throw Ap2pError.custody("fsync failed (errno \(errno))")
        }
    }

    private static func syncDirectory(_ dir: URL) throws {
        let dfd = open(dir.path, O_RDONLY)
        guard dfd >= 0 else {
            throw Ap2pError.custody("failed to open dir for fsync (errno \(errno))")
        }
        defer { Darwin.close(dfd) }
        try syncFd(dfd)
    }

    private static func excludeFromBackup(_ url: URL) {
        var mutable = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutable.setResourceValues(values)
    }

    private static func ensureSecureDirectory(_ dir: URL) throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: dir.path) {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            _ = chmod(dir.path, 0o700)
        }
        var st = stat()
        guard lstat(dir.path, &st) == 0 else {
            throw Ap2pError.custody("failed to stat custody dir (errno \(errno))")
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            throw Ap2pError.custody("custody path is not a directory")
        }
        guard st.st_uid == geteuid() else {
            throw Ap2pError.custody("custody directory owned by another user")
        }
        let perms = st.st_mode & 0o777
        guard (perms & 0o077) == 0 else {
            throw Ap2pError.custody("permissive custody directory mode: \(String(perms, radix: 8))")
        }
        excludeFromBackup(dir)
    }

    private static func readSecureFileIfExists(_ url: URL, requireStrictMode: Bool) throws -> Data? {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW)
        if fd < 0 {
            if errno == ENOENT { return nil }
            throw Ap2pError.custody("failed to open custody file (errno \(errno))")
        }
        defer { Darwin.close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0 else {
            throw Ap2pError.custody("fstat failed (errno \(errno))")
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw Ap2pError.custody("custody file is not a regular file")
        }
        guard st.st_uid == geteuid() else {
            throw Ap2pError.custody("custody file owned by another user")
        }
        if requireStrictMode {
            let perms = st.st_mode & 0o777
            guard (perms & 0o077) == 0 else {
                throw Ap2pError.custody("permissive custody file mode: \(String(perms, radix: 8))")
            }
        }
        var data = Data()
        var buf = [UInt8](repeating: 0, count: 16_384)
        while true {
            let n = read(fd, &buf, buf.count)
            if n == 0 { break }
            if n < 0 {
                if errno == EINTR { continue }
                throw Ap2pError.custody("read failed (errno \(errno))")
            }
            data.append(contentsOf: buf[0..<n])
            if data.count > 16 * 1024 * 1024 {
                throw Ap2pError.custody("custody file exceeds limit")
            }
        }
        return data
    }

    private static func createExclusive0600(data: Data, at target: URL) throws -> Bool {
        let fd = open(target.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, S_IRUSR | S_IWUSR)
        if fd < 0 {
            if errno == EEXIST { return false }
            throw Ap2pError.custody("failed to create keyfile (errno \(errno))")
        }
        defer { Darwin.close(fd) }
        do {
            try data.withUnsafeBytes { raw in
                var written = 0
                while written < raw.count {
                    let n = write(fd, raw.baseAddress!.advanced(by: written), raw.count - written)
                    if n <= 0 {
                        throw Ap2pError.custody("write failed (errno \(errno))")
                    }
                    written += n
                }
            }
            if fchmod(fd, S_IRUSR | S_IWUSR) != 0 {
                throw Ap2pError.custody("fchmod failed (errno \(errno))")
            }
            try syncFd(fd)
            excludeFromBackup(target)
            return true
        } catch {
            unlink(target.path)
            throw error
        }
    }

    private static func writeAtomic0600(data: Data, to target: URL) throws {
        let dir = target.deletingLastPathComponent()
        let tmp = dir.appendingPathComponent(".\(target.lastPathComponent).\(UUID().uuidString).tmp")
        let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, S_IRUSR | S_IWUSR)
        guard fd >= 0 else {
            throw Ap2pError.custody("failed to create temp file (errno \(errno))")
        }
        var closedFd = false
        defer { if !closedFd { Darwin.close(fd) } }
        do {
            try data.withUnsafeBytes { raw in
                var written = 0
                while written < raw.count {
                    let n = write(fd, raw.baseAddress!.advanced(by: written), raw.count - written)
                    if n <= 0 {
                        throw Ap2pError.custody("write failed (errno \(errno))")
                    }
                    written += n
                }
            }
            if fchmod(fd, S_IRUSR | S_IWUSR) != 0 {
                throw Ap2pError.custody("fchmod failed (errno \(errno))")
            }
            try syncFd(fd)
            closedFd = true
            Darwin.close(fd)
            if rename(tmp.path, target.path) != 0 {
                throw Ap2pError.custody("atomic rename failed (errno \(errno))")
            }
            excludeFromBackup(target)
            try syncDirectory(dir)
        } catch {
            unlink(tmp.path)
            throw error
        }
    }

    private func sessionURL(_ id: String) -> URL {
        dir.appendingPathComponent("\(sha256Hex(id)).sealed")
    }

    private func requireKeyData() throws -> Data {
        guard !closed else { throw Ap2pError.disposed }
        return Data(keyBytes)
    }

    public func saveSession(id: String, session: Session, guard stateGuard: SealedStateGuard) throws -> SealedExport {
        guard !id.isEmpty else { throw Ap2pError.invalidArgument("empty session id") }
        lock.lock(); defer { lock.unlock() }
        let key = try requireKeyData()
        try bindSlot(guard: stateGuard, slot: "session:\(id)")
        let exported = try session.exportSealed(storageKey: key, guard: stateGuard)
        try Self.writeAtomic0600(data: exported.blob, to: sessionURL(id))
        return exported
    }

    public func sealAndSave(
        id: String,
        session: Session,
        guard stateGuard: SealedStateGuard,
        plaintext: Data,
        theirBundleJSON: String? = nil,
        context: String? = nil
    ) throws -> Data {
        guard !id.isEmpty else { throw Ap2pError.invalidArgument("empty session id") }
        lock.lock(); defer { lock.unlock() }
        let key = try requireKeyData()
        try bindSlot(guard: stateGuard, slot: "session:\(id)")
        let env = try session.seal(plaintext: plaintext, theirBundleJSON: theirBundleJSON, context: context)
        let exported = try session.exportSealed(storageKey: key, guard: stateGuard)
        try Self.writeAtomic0600(data: exported.blob, to: sessionURL(id))
        return env
    }

    public func loadSession(id: String, expected: SealedStateGuard) throws -> (session: Session, guard: SealedStateGuard) {
        guard !id.isEmpty else { throw Ap2pError.invalidArgument("empty session id") }
        lock.lock(); defer { lock.unlock() }
        let key = try requireKeyData()
        try bindSlot(guard: expected, slot: "session:\(id)")
        guard let blob = try Self.readSecureFileIfExists(sessionURL(id), requireStrictMode: true) else {
            throw Ap2pError.custody("missing session blob")
        }
        return try Session.importSealed(config: config, storageKey: key, blob: blob, expected: expected)
    }

    public var description: String { "<redacted>" }
    public var debugDescription: String { "<redacted>" }
    public var customMirror: Mirror { Mirror(self, children: []) }
}
