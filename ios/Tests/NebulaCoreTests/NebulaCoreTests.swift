import XCTest
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import NebulaCore

private let shared="AAECAwQFBgcICQoLDA0ODxAREhM="
private let sample="""
{"account_name":"fixture-account","shared_secret":"AAECAwQFBgcICQoLDA0ODxAREhM=","identity_secret":"AAECAwQFBgcICQoLDA0ODxAREhM=","device_id":"android:11111111-2222-3333-4444-555555555555","steamid":"76561198000000000","Password":"must-not-import"}
"""
private final class FakeKeys:DeviceKeyStore {
    var bytes:Data?
    func load() throws -> Data? { bytes }
    func save(_ data:Data) throws { bytes=data }
}
final class NebulaCoreTests:XCTestCase {
    func fixture(_ name:String,_ ext:String) throws -> Data {
        if let url=Bundle.module.url(forResource:name,withExtension:ext,subdirectory:"Fixtures") { return try Data(contentsOf:url) }
        let encoded=try XCTUnwrap(Bundle.module.url(forResource:name,withExtension:ext+".b64",subdirectory:"Fixtures"))
        return try XCTUnwrap(Data(base64Encoded:String(contentsOf:encoded,encoding:.utf8).trimmingCharacters(in:.whitespacesAndNewlines)))
    }
    func testSteamGuardKnownVectors() throws {
        XCTAssertEqual(try SteamGuard.code(secret:shared,time:0),"YFG53")
        XCTAssertEqual(try SteamGuard.code(secret:shared,time:30),"YH76M")
        XCTAssertEqual(try SteamGuard.code(secret:shared,time:1_700_000_000),"7MQGM")
        XCTAssertEqual(try SteamGuard.confirmationKey(secret:shared,time:1_700_000_000,tag:"list"),"+IrXYAYk/OB1cah/r9h9SEIZQaA=")
        XCTAssertThrowsError(try SteamGuard.code(secret:"invalid",time:30))
    }
    func testMafileImportAndNoLegacyPassword() throws {
        let account=try Account(mafile:Data(sample.utf8))
        XCTAssertEqual(account.name,"fixture-account")
        XCTAssertEqual(account.steamID,"76561198000000000")
        XCTAssertNil(account.password)
        XCTAssertEqual(account.originalMafile,Data(sample.utf8))
        XCTAssertThrowsError(try Account(mafile:Data("{}".utf8)))
        let modern=sample.replacingOccurrences(of:"account_name",with:"AccountName").replacingOccurrences(of:"shared_secret",with:"SharedSecret").replacingOccurrences(of:"identity_secret",with:"IdentitySecret").replacingOccurrences(of:"device_id",with:"DeviceId")
        XCTAssertEqual(try Account(mafile:Data(modern.utf8)).sharedSecret,shared)
    }
    func testVaultRoundTripAndMissingOrWrongKey() throws {
        let folder=FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at:folder) }
        let file=folder.appendingPathComponent("vault")
        let keys=FakeKeys(); let vault=AccountVault(file:file,keys:keys)
        var account=try Account(mafile:Data(sample.utf8));account.password="saved-test-password"
        try vault.save([account]);XCTAssertEqual(try vault.load(),[account])
        let ciphertext=try Data(contentsOf:file)
        XCTAssertFalse(String(decoding:ciphertext,as:UTF8.self).contains("saved-test-password"))
        let missing=AccountVault(file:file,keys:FakeKeys())
        XCTAssertThrowsError(try missing.load());XCTAssertThrowsError(try missing.save([]))
        XCTAssertEqual(try Data(contentsOf:file),ciphertext)
        let wrong=FakeKeys();wrong.bytes=Data(repeating:0,count:32)
        XCTAssertThrowsError(try AccountVault(file:file,keys:wrong).load())
        var changed=ciphertext;changed[changed.count-1] ^= 1;try changed.write(to:file)
        XCTAssertThrowsError(try vault.load())
    }
    func testDesktopArchiveInteroperability() throws {
        let data=try fixture("desktop-transfer","zip")
        let code=String(decoding:try fixture("desktop-transfer-code","txt"),as:UTF8.self)
        let ticket=try TransferTicket(code:code)
        let accounts=try TransferImport.accounts(archive:data,ticket:ticket)
        XCTAssertEqual(accounts.count,1);XCTAssertEqual(accounts[0].name,"fixture-account")
        XCTAssertEqual(accounts[0].password,"fixture-password")
        XCTAssertEqual(try SteamGuard.code(secret:accounts[0].sharedSecret,time:1_700_000_000),"7MQGM")
        let rawKey=ticket.key.base64EncodedString()
        XCTAssertEqual(try TransferImport.accounts(archive:data,ticket:TransferTicket(code:rawKey)).count,1)
        let wrong=try TransferTicket(code:Data(repeating:0,count:32).base64EncodedString())
        XCTAssertThrowsError(try TransferImport.accounts(archive:data,ticket:wrong))
        var changed=data;changed[changed.count/2] ^= 1
        XCTAssertThrowsError(try TransferImport.accounts(archive:changed,ticket:ticket))
    }
    func testTransferOnlyAcceptsPrivateLAN() throws {
        let key=Data(repeating:1,count:32).base64EncodedString().addingPercentEncoding(withAllowedCharacters:.urlQueryAllowed)!
        XCTAssertTrue(TransferTicket.isLocalURL(URL(string:"http://192.168.1.3:12345/token")!))
        XCTAssertFalse(TransferTicket.isLocalURL(URL(string:"http://8.8.8.8:12345/token")!))
        XCTAssertFalse(TransferTicket.isLocalURL(URL(string:"http://127.0.0.1:12345/token")!))
        XCTAssertFalse(TransferTicket.isLocalURL(URL(string:"https://192.168.1.3:12345/token")!))
        XCTAssertThrowsError(try TransferTicket(code:"nebula-device://transfer?key=\(key)&url=http%3A%2F%2Fexample.com%3A80%2Ftoken"))
    }
    func testRSAKeyEncodingRejectsInvalidInput() throws {
        let data=try RSAPublicKeyDER.encode(modulus:String(repeating:"aa",count:256),exponent:"010001")
        XCTAssertEqual(data.first,0x30);XCTAssertTrue(data.count>256)
        XCTAssertThrowsError(try RSAPublicKeyDER.encode(modulus:"invalid",exponent:"010001"))
    }
    func testSessionRefreshUsesSteamAndVerifiesAccount() async throws {
        var account=try Account(mafile:Data(sample.utf8));account.refreshToken="fixture-refresh"
        let configuration=URLSessionConfiguration.ephemeral;configuration.protocolClasses=[MockProtocol.self]
        MockProtocol.handler={ request in
            XCTAssertEqual(request.url?.host,"api.steampowered.com")
            XCTAssertEqual(request.httpMethod,"POST")
            XCTAssertTrue(String(decoding:request.httpBody ?? Data(),as:UTF8.self).contains("GenerateAccessTokenForApp") == false)
            return ["response":["access_token":Self.token(subject:account.steamID)]]
        }
        let api=SteamAPI(configuration:configuration,encryptPassword:{_,_,_ in "unused"})
        let refreshed=try await api.refresh(account)
        XCTAssertEqual(SteamToken.subject(refreshed.accessToken),account.steamID)
        MockProtocol.handler={ _ in ["response":["access_token":Self.token(subject:"76561198000000001")]] }
        do { _=try await api.refresh(account);XCTFail("Wrong account accepted") } catch SteamError.wrongAccount { }
        MockProtocol.handler=nil
    }
    static func token(subject:String)->String {
        let payload=try! JSONSerialization.data(withJSONObject:["sub":subject,"exp":Date().timeIntervalSince1970+3600])
        return "e30."+payload.base64EncodedString().replacingOccurrences(of:"+",with:"-").replacingOccurrences(of:"/",with:"_").replacingOccurrences(of:"=",with:"")+".test-signature"
    }
}
private final class MockProtocol:URLProtocol {
    static var handler:((URLRequest)throws->[String:Any])?
    override class func canInit(with request:URLRequest)->Bool { true }
    override class func canonicalRequest(for request:URLRequest)->URLRequest { request }
    override func startLoading() {
        do {
            let object=try Self.handler?(request) ?? [:]
            let response=HTTPURLResponse(url:request.url!,statusCode:200,httpVersion:"HTTP/1.1",headerFields:["Content-Type":"application/json","x-eresult":"1"])!
            client?.urlProtocol(self,didReceive:response,cacheStoragePolicy:.notAllowed)
            client?.urlProtocol(self,didLoad:try JSONSerialization.data(withJSONObject:object))
            client?.urlProtocolDidFinishLoading(self)
        } catch { client?.urlProtocol(self,didFailWithError:error) }
    }
    override func stopLoading() { }
}
