import Foundation

public enum VaultError: LocalizedError {
    case invalidMafile, missingDeviceKey, damagedVault, unsupportedVersion
    public var errorDescription: String? {
        switch self {
        case .invalidMafile: return "Нужен открытый maFile с корректным shared_secret. Зашифрованные файлы сначала экспортируйте из NebulaAuth."
        case .missingDeviceKey: return "Системный ключ отсутствует. Файлы другого устройства открыть нельзя. Данные не изменены."
        case .damagedVault: return "Хранилище повреждено или создано с другим ключом. Данные не изменены."
        case .unsupportedVersion: return "Неподдерживаемая версия хранилища. Обновите приложение."
        }
    }
}

public struct Account: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var steamID: String
    public var sharedSecret: String
    public var identitySecret: String
    public var deviceID: String
    public var accessToken: String?
    public var refreshToken: String?
    public var sessionID: String
    public var password: String?
    /// Original import, including revocation/recovery fields; encrypted with the rest of the vault.
    public var originalMafile: Data

    public init(mafile data: Data, filename: String = "Steam") throws {
        guard data.count <= 4 * 1024 * 1024,
              let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw VaultError.invalidMafile }
        func normalized(_ key: String) -> String { key.lowercased().filter { $0 != "_" } }
        func item(_ object: [String: Any], _ names: String...) -> Any? {
            for name in names {
                if let pair = object.first(where: { normalized($0.key) == normalized(name) }) { return pair.value }
            }
            return nil
        }
        func string(_ value: Any?) -> String? {
            if let text = value as? String { return text }
            return (value as? NSNumber)?.stringValue
        }
        func token(_ value: Any?) -> String? {
            if let s = value as? String { return s.contains("||") ? s.components(separatedBy: "||").last : s }
            if let d = value as? [String: Any] { return string(item(d, "Token")) }
            return nil
        }
        guard let shared = string(item(root, "shared_secret")),
              let sharedBytes = Data(base64Encoded: shared), sharedBytes.count == 20 else { throw VaultError.invalidMafile }
        // Codes-only transfers omit identity_secret (confirmations become unavailable); the code generator needs only shared_secret.
        let identity: String
        if let value = string(item(root, "identity_secret")) {
            guard let identityBytes = Data(base64Encoded: value), identityBytes.count == 20 else { throw VaultError.invalidMafile }
            identity = value
        } else {
            identity = ""
        }
        let session = item(root, "Session", "SessionData", "session_data") as? [String: Any] ?? [:]
        let refresh = token(item(session, "RefreshToken", "refresh_token", "OAuthToken"))
        let access = token(item(session, "MobileToken", "AccessToken", "access_token", "steamLoginSecure"))
        let sid = string(item(root, "SteamID")) ?? string(item(session, "SteamID")) ?? SteamToken.subject(refresh) ?? ""
        // A missing SteamID is allowed for local code generation; network operations require it.
        guard sid.isEmpty || UInt64(sid) != nil else { throw VaultError.invalidMafile }
        if let subject = SteamToken.subject(refresh), !sid.isEmpty, subject != sid { throw VaultError.invalidMafile }
        if let subject = SteamToken.subject(access), !sid.isEmpty, subject != sid { throw VaultError.invalidMafile }
        id = UUID()
        name = string(item(root, "account_name")) ?? filename
        steamID = sid
        sharedSecret = shared; identitySecret = identity
        deviceID = string(item(root, "device_id")) ?? "android:" + UUID().uuidString.lowercased()
        accessToken = access; refreshToken = refresh
        sessionID = string(item(session, "SessionID", "session_id")) ?? UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        // Imported legacy password fields are deliberately ignored: they may be encrypted with an unrelated key.
        password = nil
        originalMafile = data
    }
}

public enum SteamToken {
    public static func payload(_ token: String?) -> [String: Any]? {
        guard let parts = token?.split(separator: "."), parts.count == 3 else { return nil }
        var text = String(parts[1]).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        text += String(repeating: "=", count: (4 - text.count % 4) % 4)
        guard let data = Data(base64Encoded: text) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }
    // These are parsing hints, never a substitute for server-side authentication or signature verification.
    public static func subject(_ token: String?) -> String? { payload(token)?["sub"] as? String }
    public static func expiresSoon(_ token: String?, now: Date = Date()) -> Bool {
        guard let exp = payload(token)?["exp"] as? NSNumber else { return true }
        return exp.doubleValue < now.timeIntervalSince1970 + 120
    }
}
