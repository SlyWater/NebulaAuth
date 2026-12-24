import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public protocol DeviceKeyStore {
    func load() throws -> Data?
    func save(_ data: Data) throws
}

public final class AccountVault {
    private let file: URL
    private let keys: DeviceKeyStore
    private static let header = Data("NEBMOB1\0".utf8)
    private struct Payload: Codable { let version: Int; let accounts: [Account] }
    public init(file: URL, keys: DeviceKeyStore) { self.file = file; self.keys = keys }

    private func key(create: Bool) throws -> SymmetricKey {
        if let bytes = try keys.load() {
            guard bytes.count == 32 else { throw VaultError.damagedVault }
            return SymmetricKey(data: bytes)
        }
        guard create && !FileManager.default.fileExists(atPath: file.path) else { throw VaultError.missingDeviceKey }
        let generated = SymmetricKey(size: .bits256)
        let bytes = generated.withUnsafeBytes { Data($0) }
        try keys.save(bytes)
        guard try keys.load() == bytes else { throw VaultError.missingDeviceKey }
        return generated
    }
    public func load() throws -> [Account] {
        guard FileManager.default.fileExists(atPath: file.path) else { return [] }
        let key = try key(create: false)
        let data = try Data(contentsOf: file)
        guard data.count <= 16 * 1024 * 1024, data.starts(with: Self.header) else { throw VaultError.damagedVault }
        let plain: Data
        do {
            let box = try AES.GCM.SealedBox(combined: data.dropFirst(Self.header.count))
            plain = try AES.GCM.open(box, using: key, authenticating: Self.header)
        } catch { throw VaultError.damagedVault }
        let decoded = try JSONDecoder().decode(Payload.self, from: plain)
        guard decoded.version == 1 else { throw VaultError.unsupportedVersion }
        return decoded.accounts
    }
    public func save(_ accounts: [Account]) throws {
        let key = try key(create: true)
        let plaintext = try JSONEncoder().encode(Payload(version: 1, accounts: accounts))
        guard plaintext.count <= 15 * 1024 * 1024 else { throw VaultError.damagedVault }
        let encrypted = try AES.GCM.seal(plaintext, using: key, authenticating: Self.header)
        guard let combined = encrypted.combined else { throw VaultError.damagedVault }
        var folder = file.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        #if os(iOS)
        var values = URLResourceValues(); values.isExcludedFromBackup = true
        try folder.setResourceValues(values)
        try (Self.header + combined).write(to: file, options: [.atomic, .completeFileProtection])
        #else
        try (Self.header + combined).write(to: file, options: .atomic)
        #endif
    }
}
