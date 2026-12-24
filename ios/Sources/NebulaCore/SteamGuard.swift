import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public enum SteamGuard {
    private static let alphabet = Array("23456789BCDFGHJKMNPQRTVWXY")
    public static func code(secret: String, time: UInt64) throws -> String {
        guard let key = Data(base64Encoded: secret), key.count == 20 else { throw VaultError.invalidMafile }
        let digest = mac(key: key, message: bytes(time / 30))
        let offset = Int(digest.last! & 0x0f)
        var value = (UInt32(digest[offset]) & 0x7f) << 24 | UInt32(digest[offset+1]) << 16 | UInt32(digest[offset+2]) << 8 | UInt32(digest[offset+3])
        var result = ""
        for _ in 0..<5 { result.append(alphabet[Int(value % 26)]); value /= 26 }
        return result
    }
    public static func confirmationKey(secret: String, time: UInt64, tag: String) throws -> String {
        guard let key = Data(base64Encoded: secret), key.count == 20 else { throw VaultError.invalidMafile }
        return Data(mac(key: key, message: bytes(time) + Data(tag.utf8.prefix(32)))).base64EncodedString()
    }
    private static func bytes(_ number: UInt64) -> Data {
        var value = number.bigEndian
        return withUnsafeBytes(of: &value) { Data($0) }
    }
    private static func mac(key: Data, message: Data) -> [UInt8] {
        Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: SymmetricKey(data: key)))
    }
}
