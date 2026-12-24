import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public enum SteamError: LocalizedError {
    case auth, response, http(Int), result(Int), verification, timeout, missingIdentity, wrongAccount
    public var errorDescription: String? {
        switch self {
        case .auth: return "Сессия истекла или Steam отклонил данные входа."
        case .response: return "Steam вернул неподдерживаемый ответ."
        case .http(let code): return "Ошибка соединения со Steam (HTTP \(code))."
        case .result(let code): return "Steam отклонил запрос (код \(code))."
        case .verification: return "Нужно дополнительное подтверждение входа в Steam."
        case .timeout: return "Время ожидания входа истекло. Попробуйте снова."
        case .missingIdentity: return "В maFile нет SteamID. Импортируйте полный файл аккаунта."
        case .wrongAccount: return "Steam вернул сессию другого аккаунта. Она не сохранена."
        }
    }
}

public struct Confirmation: Identifiable, Equatable, Sendable {
    public let id: String
    public let nonce: String
    public let headline: String
    public let summary: [String]
    public let warnings: [String]
    public init(id: String, nonce: String, headline: String, summary: [String], warnings: [String] = []) {
        self.id=id; self.nonce=nonce; self.headline=headline; self.summary=summary; self.warnings=warnings
    }
}

private final class NoRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

public final class SteamAPI {
    public typealias RSAEncryptor = @Sendable (_ password: String, _ modulus: String, _ exponent: String) throws -> String
    private let session: URLSession
    private let encrypt: RSAEncryptor
    private let clockLock = NSLock()
    private var timeOffset: TimeInterval = 0
    private let redirects = NoRedirects()
    public init(configuration: URLSessionConfiguration = .ephemeral, encryptPassword: @escaping RSAEncryptor) {
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = 30
        self.session = URLSession(configuration: configuration, delegate: redirects, delegateQueue: nil)
        self.encrypt = encryptPassword
    }
    deinit { session.invalidateAndCancel() }
    public func steamTime() -> UInt64 {
        clockLock.lock(); defer { clockLock.unlock() }
        return UInt64(max(0, Date().timeIntervalSince1970 + timeOffset))
    }
    private func setOffset(_ offset: Double) { clockLock.lock(); timeOffset=offset; clockLock.unlock() }
    public func synchronizeTime() async throws {
        let before = Date().timeIntervalSince1970
        let result = try await api("ITwoFactorService", "QueryTime", [:])
        guard let time = (result["server_time"] as? NSNumber)?.doubleValue ?? Double(Self.text(result["server_time"]) ?? "") else { throw SteamError.response }
        setOffset(time - (before + Date().timeIntervalSince1970) / 2)
    }
    private static func text(_ value: Any?) -> String? {
        (value as? String) ?? (value as? NSNumber)?.stringValue
    }
    private static func form(_ fields: [String: String]) -> Data {
        var components = URLComponents()
        components.queryItems = fields.sorted { $0.key < $1.key }.map { URLQueryItem(name: $0.key, value: $0.value) }
        return Data((components.percentEncodedQuery ?? "").replacingOccurrences(of: "+", with: "%2B").utf8)
    }
    private func json(_ request: URLRequest) async throws -> [String: Any] {
        guard request.url?.scheme == "https", ["api.steampowered.com", "steamcommunity.com"].contains(request.url?.host ?? "") else { throw SteamError.response }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw SteamError.response }
        if [301,302,303,307,308,401,403].contains(http.statusCode) { throw SteamError.auth }
        guard (200..<300).contains(http.statusCode) else { throw SteamError.http(http.statusCode) }
        if let result = http.value(forHTTPHeaderField: "x-eresult"), let code = Int(result), code != 1 {
            if [5,15,27,65].contains(code) { throw SteamError.auth }
            throw SteamError.result(code)
        }
        guard data.count <= 4 * 1024 * 1024, let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw SteamError.response }
        return object
    }
    private func api(_ service: String = "IAuthenticationService", _ method: String, _ input: [String: Any], get: Bool = false) async throws -> [String: Any] {
        let body = try JSONSerialization.data(withJSONObject: input)
        let encoded = Self.form(["input_json": String(decoding: body, as: UTF8.self)])
        var url = URL(string: "https://api.steampowered.com/\(service)/\(method)/v1/")!
        if get { url = URL(string: url.absoluteString + "?" + String(decoding: encoded, as: UTF8.self))! }
        var request = URLRequest(url: url)
        request.httpMethod = get ? "GET" : "POST"
        if !get { request.httpBody=encoded; request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type") }
        let object = try await json(request)
        guard let result = object["response"] as? [String: Any] else { throw SteamError.response }
        return result
    }
    public func refresh(_ account: Account) async throws -> Account {
        guard !account.steamID.isEmpty else { throw SteamError.missingIdentity }
        guard let refresh = account.refreshToken, !refresh.isEmpty else { throw SteamError.auth }
        let result = try await api("IAuthenticationService", "GenerateAccessTokenForApp", ["refresh_token": refresh, "steamid": account.steamID, "renewal_type": 1])
        guard let token = result["access_token"] as? String else { throw SteamError.auth }
        guard SteamToken.subject(token) == account.steamID else { throw SteamError.wrongAccount }
        var updated=account; updated.accessToken=token
        if let refreshed=result["refresh_token"] as? String { updated.refreshToken=refreshed }
        return updated
    }
    public func login(_ account: Account, password: String,
                      emailCode: @escaping @Sendable () async throws -> String) async throws -> Account {
        try await synchronizeTime()
        let rsa = try await api("IAuthenticationService", "GetPasswordRSAPublicKey", ["account_name": account.name], get: true)
        guard let modulus=rsa["publickey_mod"] as? String, let exponent=rsa["publickey_exp"] as? String,
              let stamp=Self.text(rsa["timestamp"]) else { throw SteamError.response }
        let encrypted=try encrypt(password, modulus, exponent)
        let begin = try await api("IAuthenticationService", "BeginAuthSessionViaCredentials", [
            "account_name": account.name, "encrypted_password": encrypted, "encryption_timestamp": stamp,
            "remember_login": true, "platform_type": 3, "persistence": 1, "website_id": "Mobile",
            "device_friendly_name": "NebulaAuth Device iPhone",
            "device_details": ["device_friendly_name": "NebulaAuth Device iPhone", "platform_type": 3, "os_type": -500]])
        guard let clientID=Self.text(begin["client_id"]), let requestID=begin["request_id"] as? String,
              let steamID=Self.text(begin["steamid"]) else { throw SteamError.response }
        guard account.steamID.isEmpty || steamID == account.steamID else { throw SteamError.wrongAccount }
        let allowed=(begin["allowed_confirmations"] as? [[String:Any]] ?? []).compactMap { ($0["confirmation_type"] as? NSNumber)?.intValue }
        if !allowed.contains(1) {
            let code: String; let kind: Int
            if allowed.contains(3) { code=try SteamGuard.code(secret: account.sharedSecret, time: steamTime()); kind=3 }
            else if allowed.contains(2) { code=try await emailCode(); kind=2 }
            else { throw SteamError.verification }
            _ = try await api("IAuthenticationService", "UpdateAuthSessionWithSteamGuardCode", ["client_id": clientID, "steamid": steamID, "code": code, "code_type": kind])
        }
        let interval=max(1, min(5, (begin["interval"] as? NSNumber)?.doubleValue ?? 2))
        for _ in 0..<20 {
            try await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000))
            let status = try await api("IAuthenticationService", "PollAuthSessionStatus", ["client_id": clientID, "request_id": requestID])
            if let access=status["access_token"] as? String, let refresh=status["refresh_token"] as? String, !access.isEmpty, !refresh.isEmpty {
                guard SteamToken.subject(access) == steamID && SteamToken.subject(refresh) == steamID else { throw SteamError.wrongAccount }
                var updated=account; updated.steamID=steamID; updated.accessToken=access; updated.refreshToken=refresh
                return updated
            }
        }
        throw SteamError.timeout
    }
    public func ensureSession(_ account: Account, emailCode: @escaping @Sendable () async throws -> String) async throws -> Account {
        if !SteamToken.expiresSoon(account.accessToken) { return account }
        do { return try await refresh(account) }
        catch SteamError.auth {
            guard let password=account.password, !password.isEmpty else { throw SteamError.auth }
            return try await login(account, password: password, emailCode: emailCode)
        }
    }
    private func community(_ account: Account, tag: String, path: String, extra: [String:String] = [:]) throws -> URLRequest {
        guard !account.steamID.isEmpty else { throw SteamError.missingIdentity }
        guard let token=account.accessToken, !token.isEmpty else { throw SteamError.auth }
        let time=steamTime()
        var fields=["p":account.deviceID, "a":account.steamID, "k":try SteamGuard.confirmationKey(secret: account.identitySecret, time: time, tag: tag), "t":String(time), "m":"react", "tag":tag]
        fields.merge(extra) { _, value in value }
        let url=URL(string: "https://steamcommunity.com/mobileconf/\(path)?" + String(decoding: Self.form(fields), as: UTF8.self))!
        var request=URLRequest(url:url)
        guard !token.contains("\r"), !token.contains("\n"), !account.sessionID.contains("\r"), !account.sessionID.contains("\n") else { throw SteamError.response }
        let encodedToken=String(decoding: Self.form(["v":account.steamID+"||"+token]),as:UTF8.self).dropFirst(2)
        let encodedSession=String(decoding: Self.form(["v":account.sessionID]),as:UTF8.self).dropFirst(2)
        request.setValue("steamLoginSecure=\(encodedToken); sessionid=\(encodedSession); mobileClient=ios; mobileClientVersion=0 (2.1.3)", forHTTPHeaderField: "Cookie")
        request.setValue("NebulaAuthDevice/0.1", forHTTPHeaderField: "User-Agent")
        return request
    }
    public func confirmations(_ account: Account) async throws -> [Confirmation] {
        let result=try await json(community(account, tag:"list", path:"getlist"))
        if result["needauth"] as? Bool == true { throw SteamError.auth }
        guard result["success"] as? Bool == true else { throw SteamError.response }
        return try (result["conf"] as? [[String:Any]] ?? []).map { item in
            guard let id=Self.text(item["id"]), let nonce=Self.text(item["nonce"]) else { throw SteamError.response }
            return Confirmation(id:id,nonce:nonce,headline:item["headline"] as? String ?? "Подтверждение Steam",summary:item["summary"] as? [String] ?? [],warnings:item["warn"] as? [String] ?? [])
        }
    }
    public func respond(_ confirmation: Confirmation, account: Account, allow: Bool) async throws {
        let operation=allow ? "allow" : "cancel"
        let result=try await json(community(account,tag:operation,path:"ajaxop",extra:["op":operation,"cid":confirmation.id,"ck":confirmation.nonce]))
        if result["needauth"] as? Bool == true { throw SteamError.auth }
        guard result["success"] as? Bool == true else { throw SteamError.response }
    }
}
