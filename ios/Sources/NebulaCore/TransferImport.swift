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

public struct TransferTicket: Sendable {
    public let key: Data
    public let digest: String?
    public let downloadURL: URL?
    public init(code: String) throws {
        if let components=URLComponents(string:code), components.scheme == "nebula-device" {
            guard ["import","transfer"].contains(components.host ?? "") else { throw VaultError.invalidMafile }
            let fields=components.queryItems ?? []
            guard fields.filter({$0.name == "key"}).count == 1,
                  let value=fields.first(where:{$0.name == "key"})?.value else { throw VaultError.invalidMafile }
            key=try Self.key(value)
            digest=fields.first(where:{$0.name == "sha256"})?.value
            if let raw=fields.first(where:{$0.name == "url"})?.value {
                guard let url=URL(string:raw), Self.isLocalURL(url) else { throw VaultError.invalidMafile }
                downloadURL=url
            } else { downloadURL=nil }
            if let digest, digest.count != 64 || !digest.allSatisfy({$0.isHexDigit}) { throw VaultError.invalidMafile }
        } else { key=try Self.key(code); digest=nil; downloadURL=nil }
    }
    private static func key(_ text: String) throws -> Data {
        var value=text.trimmingCharacters(in:.whitespacesAndNewlines).replacingOccurrences(of:"-",with:"+").replacingOccurrences(of:"_",with:"/")
        value += String(repeating:"=",count:(4-value.count%4)%4)
        guard let data=Data(base64Encoded:value),data.count == 32 else { throw VaultError.invalidMafile }
        return data
    }
    public static func isLocalURL(_ url: URL) -> Bool {
        guard url.scheme == "http", url.user == nil, url.password == nil, url.fragment == nil, url.query == nil,
              let host=url.host, let port=url.port,(1...65535).contains(port),url.path.count <= 100 else { return false }
        if host.hasSuffix(".local"), host.count < 254 { return true }
        let parts=host.split(separator:".")
        guard parts.count == 4 else { return false }
        let numbers=parts.compactMap { Int($0) }
        guard numbers.count == 4,numbers.allSatisfy({(0...255).contains($0)}) else { return false }
        return numbers[0] == 10 || numbers[0] == 192 && numbers[1] == 168 || numbers[0] == 172 && (16...31).contains(numbers[1]) || numbers[0] == 169 && numbers[1] == 254
    }
}

public enum TransferImport {
    public static let maximumSize=16*1024*1024
    private struct Manifest: Decodable { let format:String;let version:Int;let cipher:String;let accountCount:Int }
    private struct Entry: Decodable { let name:String;let json:String;let password:String? }
    private struct Payload: Decodable { let version:Int;let mafiles:[Entry] }
    public static func isTransfer(_ data:Data) -> Bool {
        do { let zip:Archive = try Archive(data:data,accessMode:.read); return zip["manifest.json"] != nil }
        catch { return false }
    }
    public static func accounts(archive data:Data,ticket:TransferTicket) throws -> [Account] {
        guard data.count <= maximumSize else { throw VaultError.invalidMafile }
        if let digest=ticket.digest {
            let actual=SHA256.hash(data:data).map { String(format:"%02x",$0) }.joined()
            guard actual == digest.lowercased() else { throw VaultError.damagedVault }
        }
        let zip=try Archive(data:data,accessMode:.read)
        guard Array(zip).map(\.path).sorted() == ["manifest.json","payload.bin"] else { throw VaultError.invalidMafile }
        let manifestData=try contents(zip,"manifest.json",limit:4096)
        let manifest=try JSONDecoder().decode(Manifest.self,from:manifestData)
        guard manifest.format == "nebula-transfer",manifest.version == 1,manifest.cipher == "AES-256-GCM",
              (1...1000).contains(manifest.accountCount) else { throw VaultError.unsupportedVersion }
        let ciphertext=try contents(zip,"payload.bin",limit:maximumSize)
        let plain:Data
        do { plain=try AES.GCM.open(AES.GCM.SealedBox(combined:ciphertext),using:SymmetricKey(data:ticket.key),authenticating:manifestData) }
        catch { throw VaultError.damagedVault }
        let payload=try JSONDecoder().decode(Payload.self,from:plain)
        guard payload.version == 1,payload.mafiles.count == manifest.accountCount else { throw VaultError.damagedVault }
        return try payload.mafiles.map { entry in
            var account=try Account(mafile:Data(entry.json.utf8),filename:entry.name)
            account.password=entry.password
            return account
        }
    }
    /// Existing ordinary ZIP exports are imported without extracting files to disk.
    public static func plainArchive(_ data:Data) throws -> [Account] {
        guard data.count <= maximumSize else { throw VaultError.invalidMafile }
        let zip=try Archive(data:data,accessMode:.read)
        let entries=Array(zip).filter { $0.type == .file && ($0.path.lowercased().hasSuffix(".mafile") || $0.path.lowercased().hasSuffix(".json")) }
        guard !entries.isEmpty,entries.count <= 1000 else { throw VaultError.invalidMafile }
        var total=0
        return try entries.map { entry in
            let bytes=try contents(zip,entry.path,limit:4*1024*1024)
            total += bytes.count
            guard total <= maximumSize else { throw VaultError.invalidMafile }
            return try Account(mafile:bytes,filename:URL(fileURLWithPath:entry.path).deletingPathExtension().lastPathComponent)
        }
    }
    private static func contents(_ zip:Archive,_ name:String,limit:Int) throws -> Data {
        guard let entry=zip[name],entry.type == .file,entry.uncompressedSize <= UInt64(limit) else { throw VaultError.invalidMafile }
        var result=Data()
        _ = try zip.extract(entry) { part in
            guard result.count+part.count <= limit else { throw VaultError.invalidMafile }
            result.append(part)
        }
        return result
    }
}

private final class TransferDownloadDelegate: NSObject, URLSessionDownloadDelegate {
    func urlSession(_ session:URLSession,task:URLSessionTask,willPerformHTTPRedirection response:HTTPURLResponse,newRequest:URLRequest,completionHandler:@escaping(URLRequest?)->Void) { completionHandler(nil) }
    func urlSession(_ session:URLSession,downloadTask:URLSessionDownloadTask,didWriteData:Int64,totalBytesWritten:Int64,totalBytesExpectedToWrite:Int64) {
        if totalBytesWritten > Int64(TransferImport.maximumSize) || totalBytesExpectedToWrite > Int64(TransferImport.maximumSize) { downloadTask.cancel() }
    }
    func urlSession(_ session:URLSession,downloadTask:URLSessionDownloadTask,didFinishDownloadingTo:URL) { }
}

public enum TransferDownload {
    public static func fetch(_ ticket:TransferTicket) async throws -> Data {
        guard let url=ticket.downloadURL,TransferTicket.isLocalURL(url) else { throw VaultError.invalidMafile }
        var request=URLRequest(url:url)
        request.httpMethod = "GET"
        request.timeoutInterval = 20
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let configuration=URLSessionConfiguration.ephemeral
        configuration.urlCache = nil; configuration.httpCookieStorage = nil; configuration.urlCredentialStorage = nil
        configuration.timeoutIntervalForRequest = 20; configuration.timeoutIntervalForResource = 25
        let session=URLSession(configuration:configuration)
        defer { session.invalidateAndCancel() }
        let (data,response)=try await session.data(for:request)
        guard let http=response as? HTTPURLResponse,http.statusCode == 200 else { throw SteamError.response }
        guard data.count <= TransferImport.maximumSize else { throw VaultError.invalidMafile }
        return data
    }
}
