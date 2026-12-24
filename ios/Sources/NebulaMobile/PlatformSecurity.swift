#if os(iOS)
import Foundation
import Security
import NebulaCore

struct KeychainFailure: LocalizedError {
    let status: OSStatus
    var errorDescription: String? { "Системное хранилище iPhone недоступно (\(status)). Разблокируйте устройство." }
}

final class KeychainKeyStore: DeviceKeyStore {
    private var query: [String: Any] { [kSecClass as String:kSecClassGenericPassword,
        kSecAttrService as String:"local.slywater.NebulaDevice.vault",
        kSecAttrAccount as String:"accounts-key-v1",
        kSecAttrSynchronizable as String:false] }
    func load() throws -> Data? {
        var q=query; q[kSecReturnData as String]=true; q[kSecMatchLimit as String]=kSecMatchLimitOne
        var result: CFTypeRef?
        let status=SecItemCopyMatching(q as CFDictionary,&result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let bytes=result as? Data else { throw KeychainFailure(status:status) }
        return bytes
    }
    func save(_ data: Data) throws {
        var q=query; q[kSecValueData as String]=data
        q[kSecAttrAccessible as String]=kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status=SecItemAdd(q as CFDictionary,nil)
        guard status == errSecSuccess else { throw KeychainFailure(status:status) }
    }
}

enum SystemRSA {
    static func encrypt(_ password: String, modulus: String, exponent: String) throws -> String {
        let der=try RSAPublicKeyDER.encode(modulus:modulus,exponent:exponent)
        let attributes: [String:Any]=[kSecAttrKeyType as String:kSecAttrKeyTypeRSA,kSecAttrKeyClass as String:kSecAttrKeyClassPublic]
        var error: Unmanaged<CFError>?
        guard let key=SecKeyCreateWithData(der as CFData,attributes as CFDictionary,&error) else { throw SteamError.response }
        guard SecKeyIsAlgorithmSupported(key,.encrypt,.rsaEncryptionPKCS1),
              let encrypted=SecKeyCreateEncryptedData(key,.rsaEncryptionPKCS1,Data(password.utf8) as CFData,&error) else { throw SteamError.response }
        return (encrypted as Data).base64EncodedString()
    }
}
#endif
