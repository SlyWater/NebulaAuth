import Foundation

/// Encodes Steam's public RSA parameters for the platform Security framework. No private-key arithmetic.
public enum RSAPublicKeyDER {
    public static func encode(modulus: String, exponent: String) throws -> Data {
        let n=try hex(modulus), e=try hex(exponent)
        guard n.count >= 128 && n.count <= 1024, !e.isEmpty, e.count <= 8 else { throw SteamError.response }
        return field(tag:0x30,content:integer(n)+integer(e))
    }
    private static func hex(_ value: String) throws -> Data {
        let text=value.count % 2 == 0 ? value : "0"+value
        guard text.count <= 2050 else { throw SteamError.response }
        var result=Data(); var index=text.startIndex
        while index < text.endIndex {
            let end=text.index(index,offsetBy:2)
            guard let byte=UInt8(text[index..<end],radix:16) else { throw SteamError.response }
            result.append(byte); index=end
        }
        return result
    }
    private static func integer(_ data: Data) -> Data {
        var value=Data(data.drop(while:{$0 == 0}))
        if value.isEmpty { value.append(0) }
        if value.first! & 0x80 != 0 { value.insert(0,at:0) }
        return field(tag:0x02,content:value)
    }
    private static func field(tag: UInt8,content:Data) -> Data {
        var length=content.count
        var prefix=Data([tag])
        if length < 128 { prefix.append(UInt8(length)) }
        else {
            var bytes=[UInt8]()
            while length > 0 { bytes.insert(UInt8(length & 255),at:0); length >>= 8 }
            prefix.append(0x80 | UInt8(bytes.count)); prefix.append(contentsOf:bytes)
        }
        return prefix+content
    }
}
