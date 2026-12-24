#if os(iOS)
import Foundation
import SwiftUI
import LocalAuthentication
import NebulaCore

@MainActor final class MobileModel: ObservableObject {
    @Published var accounts=[Account]()
    @Published var unlocked=false
    @Published var unlocking=false
    @Published var busy=false
    @Published var error:String?
    @Published var note:String?
    @Published var staged=[Account]()
    @Published var confirmations=[UUID:[Confirmation]]()
    @Published var needsEmailCode=false
    var pendingEmail:CheckedContinuation<String,Error>?
    var ticket:TransferTicket?
    private var queuedURL:URL?
    private var pendingUnlockAttempted=false
    private var operation:Task<Void,Never>?
    private var authentication:LAContext?
    let api=SteamAPI(encryptPassword: { try SystemRSA.encrypt($0,modulus:$1,exponent:$2) })
    private let vault:AccountVault
    init() {
        let folder=FileManager.default.urls(for:.applicationSupportDirectory,in:.userDomainMask)[0].appendingPathComponent("NebulaDevice",isDirectory:true)
        vault=AccountVault(file:folder.appendingPathComponent("accounts.encrypted"),keys:KeychainKeyStore())
    }
    func unlock() async {
        guard !unlocking && !unlocked else { return }
        if queuedURL != nil { pendingUnlockAttempted=true }
        unlocking=true; defer { unlocking=false }
        do {
            let context=LAContext(); authentication=context
            try await context.evaluatePolicy(.deviceOwnerAuthentication,localizedReason:"Открыть аккаунты NebulaAuth Device")
            accounts=try vault.load(); unlocked=true
            if let url=queuedURL { queuedURL=nil; open(url) }
        } catch { self.error=error.localizedDescription }
    }
    func lock() {
        authentication?.invalidate(); authentication=nil
        operation?.cancel(); pendingEmail?.resume(throwing:CancellationError()); pendingEmail=nil; needsEmailCode=false
        accounts=[]; confirmations=[:]; staged=[]; ticket=nil; unlocked=false; note=nil
    }
    func run(_ body:@escaping @MainActor () async throws -> Void) {
        guard !busy && unlocked else { return }
        busy=true
        operation=Task { @MainActor in
            defer { busy=false; operation=nil }
            do { try await body() }
            catch is CancellationError { }
            catch { self.error=error.localizedDescription }
        }
    }
    func account(_ id:UUID) -> Account? { accounts.first(where:{$0.id == id}) }
    func commit(_ values:[Account]) throws {
        try Task.checkCancellation()
        guard unlocked else { throw CancellationError() }
        try vault.save(values); accounts=values
    }
    func update(_ account:Account) throws {
        guard let index=accounts.firstIndex(where:{$0.id == account.id}) else { throw CancellationError() }
        var all=accounts; all[index]=account; try commit(all)
    }
    func savePassword(_ password:String,id:UUID) {
        do { guard var value=account(id) else { return }; value.password=password.isEmpty ? nil : password; try update(value); note="Пароль сохранён в хранилище этого iPhone." }
        catch { self.error=error.localizedDescription }
    }
    func remove(_ id:UUID) { do { try commit(accounts.filter{$0.id != id}); confirmations[id]=nil } catch { self.error=error.localizedDescription } }
    func finishEmail(_ code:String?) { let continuation=pendingEmail; pendingEmail=nil; needsEmailCode=false; if let code,!code.isEmpty { continuation?.resume(returning:code) } else { continuation?.resume(throwing:CancellationError()) } }
    func emailCode() async throws -> String {
        try Task.checkCancellation()
        return try await withCheckedThrowingContinuation { pendingEmail=$0; needsEmailCode=true }
    }
    func login(_ id:UUID,password:String,save:Bool) {
        guard let value=account(id) else { return }
        run { [self] in
            var updated=try await api.login(value,password:password,emailCode:{ [weak self] in guard let self else { throw CancellationError() }; return try await self.emailCode() })
            updated.password=save ? password:nil
            try update(updated); note="Сессия обновлена."
        }
    }
    func loadConfirmations(_ id:UUID) {
        guard let value=account(id) else { return }
        run { [self] in
            try await api.synchronizeTime()
            var updated=try await api.ensureSession(value,emailCode:{ [weak self] in guard let self else { throw CancellationError() }; return try await self.emailCode() })
            let list:[Confirmation]
            do { list=try await api.confirmations(updated) }
            catch SteamError.auth {
                // A server-side invalidation can happen before the access token's expiry.
                updated.accessToken=nil
                updated=try await api.ensureSession(updated,emailCode:{ [weak self] in guard let self else { throw CancellationError() }; return try await self.emailCode() })
                list=try await api.confirmations(updated)
            }
            try update(updated); confirmations[id]=list; note=list.isEmpty ? "Нет ожидающих подтверждений." : nil
        }
    }
    func respond(_ confirmation:Confirmation,id:UUID,allow:Bool) {
        guard let value=account(id) else { return }
        run { [self] in
            try await api.respond(confirmation,account:value,allow:allow)
            try Task.checkCancellation()
            confirmations[id]?.removeAll { $0.id == confirmation.id }
            note=allow ? "Подтверждено в Steam." : "Отклонено в Steam."
        }
    }
    func open(_ url:URL) {
        guard unlocked else { queuedURL=url; pendingUnlockAttempted=unlocking; return }
        if url.scheme == "nebula-device" { scan(url.absoluteString) } else { importFiles([url]) }
    }
    /// One authentication attempt per incoming Camera/Files link; cancellation never starts a prompt loop.
    func unlockPendingTransferIfNeeded() {
        guard queuedURL != nil, !pendingUnlockAttempted, !unlocked, !unlocking else { return }
        pendingUnlockAttempted=true
        Task { await unlock() }
    }
    func cancelTransfer() {
        operation?.cancel(); busy=false; note="Передача отменена. Убедитесь, что ПК и iPhone в одной Wi‑Fi сети."
    }
    func scan(_ code:String) {
        do {
            let parsed=try TransferTicket(code:code); ticket=parsed
            if parsed.downloadURL != nil {
                note="Подключение к ПК…"
                run { [self] in
                    let data=try await TransferDownload.fetch(parsed)
                    try Task.checkCancellation()
                    staged=try TransferImport.accounts(archive:data,ticket:parsed)
                    // A QR transfer is an explicit one-time action. Finish it automatically so the user never has to open Files or confirm a second dialog.
                    applyImport()
                }
            } else { note="Код принят. Для автоматической передачи отсканируйте QR с кнопкой Wi‑Fi на ПК." }
        } catch { self.error=error.localizedDescription; note="Передача не началась." }
    }
    func importFiles(_ urls:[URL]) {
        run { [self] in
            var imported=[Account]()
            guard urls.count <= 1000 else { throw VaultError.invalidMafile }
            var total=0
            for url in urls {
                let accessed=url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                let size=try url.resourceValues(forKeys:[.fileSizeKey]).fileSize ?? Int.max
                guard size <= TransferImport.maximumSize else { throw VaultError.invalidMafile }
                total += size; guard total <= TransferImport.maximumSize else { throw VaultError.invalidMafile }
                let data=try Data(contentsOf:url)
                // "Open in…" can leave a plaintext copy in our Documents/Inbox. Consume only that app-owned copy;
                // files selected in another app's storage remain untouched.
                let inbox=FileManager.default.urls(for:.documentDirectory,in:.userDomainMask)[0].appendingPathComponent("Inbox",isDirectory:true).standardizedFileURL.resolvingSymlinksInPath()
                if url.standardizedFileURL.resolvingSymlinksInPath().path.hasPrefix(inbox.path+"/") {
                    try FileManager.default.removeItem(at:url)
                }
                if data.starts(with:[0x50,0x4b]) {
                    if TransferImport.isTransfer(data) {
                        guard let ticket else { throw MissingTransferCode() }
                        imported += try TransferImport.accounts(archive:data,ticket:ticket)
                    } else { imported += try TransferImport.plainArchive(data) }
                } else { imported.append(try Account(mafile:data,filename:url.deletingPathExtension().lastPathComponent)) }
            }
            guard imported.count <= 1000 else { throw VaultError.invalidMafile }
            try Task.checkCancellation(); staged=imported; note="Проверьте аккаунты и подтвердите импорт."
        }
    }
    func applyImport() {
        do {
            var all=accounts
            for var incoming in staged {
                if let index=all.firstIndex(where:{ (!$0.steamID.isEmpty && $0.steamID == incoming.steamID) || ($0.steamID.isEmpty && incoming.steamID.isEmpty && $0.name.caseInsensitiveCompare(incoming.name) == .orderedSame) }) {
                    incoming.id=all[index].id
                    if incoming.password == nil { incoming.password=all[index].password }
                    all[index]=incoming
                } else { all.append(incoming) }
            }
            let count=staged.count; try commit(all); staged=[]; ticket=nil; note="Импортировано аккаунтов: \(count). Данные защищены ключом этого iPhone."
        } catch { self.error=error.localizedDescription }
    }
}
struct MissingTransferCode:LocalizedError { var errorDescription:String? { "Отсканируйте QR-код передачи с ПК. Выбор архива нужен только для ручного импорта." } }
#endif
