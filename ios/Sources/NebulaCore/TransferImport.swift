import Foundation
import ZIPFoundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public enum TransferError: LocalizedError {
    case invalidCode, expired, gone, incomplete, damaged
    public var errorDescription: String? {
        switch self {
        case .invalidCode: return "Это не код передачи NebulaAuth Device. Отсканируйте QR-код, созданный на ПК."
        case .expired: return "Срок действия QR-кода истёк (5 минут). Нажмите «Передать на iPhone» на ПК ещё раз."
        case .gone: return "Часть передачи уже сгорела, истекла или удалена. Создайте новый QR-код на ПК."
        case .incomplete: return "Получены не все части передачи. Повторите сканирование, пока QR действует."
        case .damaged: return "Часть передачи повреждена или собрана из чужих частей. Данные не импортированы."
        }
    }
}

public struct TransferPart: Sendable {
    public let index: Int
    public let url: URL
    public let nonce: Data
    public let key: Data
}

/// Binary drop ticket carried inside the QR code: NBD2 | dropId(16) | expiresAt(8) | count(1) | flags(1) | parts{urlLen(2), url, nonce(12), key(32)}.
public struct TransferTicket: Sendable {
    public let dropId: Data
    public let expiresAtUnix: Int64
    public let profile: String
    public let includesPasswords: Bool
    public let parts: [TransferPart]
    public let code: String

    public init(code: String) throws {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        let prefix = "nebula-device://drop?d="
        guard trimmed.hasPrefix(prefix) else { throw TransferError.invalidCode }
        let bytes = [UInt8](try Self.decodeBase64URL(String(trimmed.dropFirst(prefix.count))))
        var offset = 0
        func take(_ count: Int) throws -> [UInt8] {
            guard count >= 0, offset + count <= bytes.count else { throw TransferError.invalidCode }
            let slice = Array(bytes[offset..<(offset + count)])
            offset += count
            return slice
        }
        guard bytes.count >= 4 + 16 + 8 + 1 + 1, try take(4) == Array("NBD2".utf8) else { throw TransferError.invalidCode }
        let dropId = Data(try take(16))
        let expiryBytes = try take(8)
        let expiresAt = expiryBytes.reduce(Int64(0)) { ($0 << 8) | Int64($1) }
        let count = Int(try take(1)[0])
        let flags = try take(1)[0]
        guard (3...8).contains(count), (flags >> 3) == 0 else { throw TransferError.invalidCode }
        let profileBits = Int((flags >> 1) & 3)
        guard profileBits <= 1 else { throw TransferError.invalidCode }
        var parts = [TransferPart]()
        for index in 0..<count {
            let lengthBytes = try take(2)
            let urlLength = Int(lengthBytes[0]) << 8 | Int(lengthBytes[1])
            guard urlLength > 0, urlLength <= 400 else { throw TransferError.invalidCode }
            let urlBytes = try take(urlLength)
            guard let urlText = String(data: Data(urlBytes), encoding: .utf8),
                  let url = URL(string: urlText), Self.isAllowedPartURL(url) else { throw TransferError.invalidCode }
            let nonce = Data(try take(12))
            let key = Data(try take(32))
            parts.append(TransferPart(index: index, url: url, nonce: nonce, key: key))
        }
        guard offset == bytes.count else { throw TransferError.invalidCode }
        self.dropId = dropId
        self.expiresAtUnix = expiresAt
        self.profile = profileBits == 1 ? "full" : "codes"
        self.includesPasswords = (flags & 1) != 0
        self.parts = parts
        self.code = trimmed
    }

    public var expiresAt: Date { Date(timeIntervalSince1970: TimeInterval(expiresAtUnix)) }
    /// Small clock-skew allowance; the open host enforces the exact five-minute expiry.
    public func isExpired(now: Date = Date()) -> Bool { now.timeIntervalSince1970 > Double(expiresAtUnix) + 120 }

    static func decodeBase64URL(_ text: String) throws -> Data {
        guard !text.isEmpty, text.count % 4 != 1 else { throw TransferError.invalidCode }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        guard text.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { throw TransferError.invalidCode }
        var value = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        value += String(repeating: "=", count: (4 - value.count % 4) % 4)
        guard let data = Data(base64Encoded: value) else { throw TransferError.invalidCode }
        return data
    }

    public static func isAllowedPartURL(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(), let host = url.host, !host.isEmpty,
              url.user == nil, url.password == nil, url.fragment == nil, url.query == nil else { return false }
        guard url.absoluteString.count <= 180 else { return false }
        if scheme == "https" { return host.count <= 253 && url.path.count <= 160 }
        if scheme == "http" { return isLocalURL(url) }
        return false
    }

    public static func isLocalURL(_ url: URL) -> Bool {
        guard url.scheme == "http", url.user == nil, url.password == nil, url.fragment == nil, url.query == nil,
              let host = url.host, let port = url.port, (1...65535).contains(port), url.path.count <= 100 else { return false }
        if host.hasSuffix(".local"), host.count < 254 { return true }
        let parts = host.split(separator: ".")
        guard parts.count == 4 else { return false }
        let numbers = parts.compactMap { Int($0) }
        guard numbers.count == 4, numbers.allSatisfy({ (0...255).contains($0) }) else { return false }
        return numbers[0] == 10 || numbers[0] == 192 && numbers[1] == 168 || numbers[0] == 172 && (16...31).contains(numbers[1]) || numbers[0] == 169 && numbers[1] == 254
    }

    func payloadAAD() -> Data { Data("nebula-drop-v2|\(Self.hex(dropId))|\(expiresAtUnix)".utf8) }
    func partAAD(index: Int) -> Data { Data("nebula-drop-part-v2|\(Self.hex(dropId))|\(expiresAtUnix)|\(index)|\(parts.count)".utf8) }
    private static func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }
}

public enum TransferImport {
    public static let maximumSize = 16 * 1024 * 1024
    public static let maximumPartSize = 2 * 1024 * 1024
    private static let minimumPartBytes = 32 + 16

    private struct Payload: Decodable {
        let format: String
        let version: Int
        let profile: String
        let includesPasswords: Bool
        let accounts: [Entry]
    }
    private struct Entry: Decodable {
        let name: String
        let mafile: String
        let password: String?
    }

    /// Reconstructs accounts from downloaded encrypted parts. All parts are required: the payload key is split into XOR shares.
    public static func accounts(parts: [Data], ticket: TransferTicket) throws -> [Account] {
        guard parts.count == ticket.parts.count else { throw TransferError.incomplete }
        var master = [UInt8](repeating: 0, count: 32)
        var assembled = [UInt8]()
        for (position, part) in ticket.parts.enumerated() {
            let raw = parts[position]
            guard raw.count <= maximumPartSize else { throw TransferError.damaged }
            let text = String(decoding: raw, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            let sealedBytes: [UInt8]
            do { sealedBytes = [UInt8](try TransferTicket.decodeBase64URL(text)) }
            catch { throw TransferError.damaged }
            guard sealedBytes.count >= minimumPartBytes else { throw TransferError.damaged }
            let plain: [UInt8]
            do {
                let ciphertext = Data(sealedBytes[0..<(sealedBytes.count - 16)])
                let tag = Data(sealedBytes[(sealedBytes.count - 16)...])
                let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: part.nonce), ciphertext: ciphertext, tag: tag)
                plain = [UInt8](try AES.GCM.open(box, using: SymmetricKey(data: part.key), authenticating: ticket.partAAD(index: part.index)))
            } catch { throw TransferError.damaged }
            guard plain.count >= 33 else { throw TransferError.damaged }
            for i in 0..<32 { master[i] ^= plain[i] }
            assembled.append(contentsOf: plain[32...])
        }
        guard assembled.count >= 12 + 16 else { throw TransferError.damaged }
        let nonce = Data(assembled[0..<12])
        let ciphertext = Data(assembled[12..<(assembled.count - 16)])
        let tag = Data(assembled[(assembled.count - 16)...])
        let clear: Data
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: ciphertext, tag: tag)
            clear = try AES.GCM.open(box, using: SymmetricKey(data: Data(master)), authenticating: ticket.payloadAAD())
        } catch { throw TransferError.damaged }
        let payload: Payload
        do { payload = try JSONDecoder().decode(Payload.self, from: clear) }
        catch { throw TransferError.damaged }
        guard payload.format == "nebula-drop", payload.version == 2,
              payload.profile == ticket.profile, payload.includesPasswords == ticket.includesPasswords,
              (1...1000).contains(payload.accounts.count) else { throw TransferError.damaged }
        return try payload.accounts.map { entry in
            var account = try Account(mafile: Data(entry.mafile.utf8), filename: entry.name)
            account.password = entry.password
            return account
        }
    }

    /// Existing ordinary ZIP exports are imported without extracting files to disk.
    public static func plainArchive(_ data: Data) throws -> [Account] {
        guard data.count <= maximumSize else { throw VaultError.invalidMafile }
        let zip = try Archive(data: data, accessMode: .read)
        let entries = Array(zip).filter { $0.type == .file && ($0.path.lowercased().hasSuffix(".mafile") || $0.path.lowercased().hasSuffix(".json")) }
        guard !entries.isEmpty, entries.count <= 1000 else { throw VaultError.invalidMafile }
        var total = 0
        return try entries.map { entry in
            let bytes = try contents(zip, entry.path, limit: 4 * 1024 * 1024)
            total += bytes.count
            guard total <= maximumSize else { throw VaultError.invalidMafile }
            return try Account(mafile: bytes, filename: URL(fileURLWithPath: entry.path).deletingPathExtension().lastPathComponent)
        }
    }

    private static func contents(_ zip: Archive, _ name: String, limit: Int) throws -> Data {
        guard let entry = zip[name], entry.type == .file, entry.uncompressedSize <= UInt64(limit) else { throw VaultError.invalidMafile }
        var result = Data()
        _ = try zip.extract(entry) { part in
            guard result.count + part.count <= limit else { throw VaultError.invalidMafile }
            result.append(part)
        }
        return result
    }
}

public enum TransferDownload {
    public static func fetchPart(_ url: URL) async throws -> Data {
        guard TransferTicket.isAllowedPartURL(url) else { throw TransferError.invalidCode }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = 15
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.timeoutIntervalForRequest = 15
        configuration.timeoutIntervalForResource = 25
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw TransferError.gone }
        if http.statusCode == 404 || http.statusCode == 410 { throw TransferError.gone }
        guard http.statusCode == 200 else { throw TransferError.gone }
        guard data.count <= TransferImport.maximumPartSize else { throw TransferError.damaged }
        return data
    }

    public static func fetchPartWithRetry(_ url: URL, attempts: Int = 3) async throws -> Data {
        var lastError: Error = TransferError.gone
        for attempt in 0..<attempts {
            try Task.checkCancellation()
            do { return try await fetchPart(url) }
            catch is CancellationError { throw CancellationError() }
            catch let error as TransferError {
                lastError = error
                if case .gone = error { throw error }
            } catch { lastError = error }
            if attempt + 1 < attempts {
                try await Task.sleep(nanoseconds: UInt64(400_000_000 * (attempt + 1)))
            }
        }
        throw lastError
    }
}
