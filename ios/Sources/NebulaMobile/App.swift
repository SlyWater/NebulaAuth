#if os(iOS)
import SwiftUI
import UniformTypeIdentifiers
import UIKit
import NebulaCore

@main struct NebulaDeviceApp:App {
    @StateObject private var model=MobileModel()
    @Environment(\.scenePhase) private var phase
    var body:some Scene {
        WindowGroup {
            RootView().environmentObject(model)
                .overlay { if phase != .active { Color(uiColor:.systemBackground).ignoresSafeArea().overlay(Image(systemName:"lock.shield.fill").font(.system(size:64)).foregroundStyle(.indigo)) } }
                .onChange(of:phase) { _,value in
                    if value == .background { model.lock() }
                    else if value == .active { model.unlockPendingTransferIfNeeded() }
                }
                .onOpenURL { model.open($0); if phase == .active { model.unlockPendingTransferIfNeeded() } }
        }
    }
}

struct RootView:View {
    @EnvironmentObject var model:MobileModel
    @State private var showImport=false
    @State private var email=""
    @State private var deleteID:UUID?
    @Environment(\.scenePhase) private var phase
    var body:some View {
        Group {
            if model.unlocked {
                NavigationStack {
                    List {
                        if model.accounts.isEmpty {
                            Section {
                                VStack(spacing:16) {
                                    Image(systemName:"qrcode.viewfinder").font(.system(size:52,weight:.medium)).foregroundStyle(.indigo)
                                    Text("Аккаунтов пока нет").font(.title3.bold())
                                    Text("Откройте NebulaAuth Device на ПК, нажмите «Передать на iPhone» и отсканируйте QR. Шифрованные части скачаются через интернет и сгорят после чтения.").multilineTextAlignment(.center).foregroundStyle(.secondary)
                                    Button { showImport=true } label:{ Label("Получить аккаунты с ПК",systemImage:"arrow.down.circle.fill") }.buttonStyle(.borderedProminent)
                                }.frame(maxWidth:.infinity).padding(.vertical,28)
                            }.listRowBackground(Color.clear)
                        }
                        if let note=model.note { Section { Text(note).font(.footnote).foregroundStyle(.secondary) } }
                        ForEach(model.accounts) { account in
                            NavigationLink { AccountView(id:account.id) } label: {
                                HStack { Image(systemName:"person.crop.circle.fill").font(.title2).foregroundStyle(.indigo); VStack(alignment:.leading) { Text(account.name); Text(account.steamID.isEmpty ? "Только Steam Guard" : account.steamID).font(.caption).foregroundStyle(.secondary) } }
                            }.swipeActions { Button("Удалить",role:.destructive) { deleteID=account.id } }
                        }
                    }.navigationTitle("NebulaAuth Device")
                    .toolbar {
                        ToolbarItem(placement:.topBarLeading) { Button { model.lock() } label:{Image(systemName:"lock.fill")} }
                        ToolbarItem(placement:.topBarTrailing) { Button { showImport=true } label:{Label("Импорт с ПК",systemImage:"qrcode.viewfinder")} }
                    }
                }
            } else {
                VStack(spacing:24) {
                    Image(systemName:"lock.shield.fill").font(.system(size:76)).foregroundStyle(.indigo)
                    Text("NebulaAuth Device").font(.largeTitle.bold())
                    Text("Аккаунты зашифрованы и привязаны к этому iPhone.").multilineTextAlignment(.center).foregroundStyle(.secondary)
                    Button("Разблокировать") { Task { await model.unlock() } }.buttonStyle(.borderedProminent).disabled(model.unlocking)
                    if model.unlocking { ProgressView() }
                }.padding(32).task { if phase == .active { await model.unlock() } }
            }
        }.privacySensitive()
        .onChange(of:model.unlocked) { _,value in if !value { showImport=false; email=""; deleteID=nil } }
        .sheet(isPresented:$showImport) { ImportView() }
        .sheet(isPresented:Binding(get:{!showImport && !model.staged.isEmpty},set:{if !$0 { model.staged=[] }})) { ImportPreview() }
        .alert("NebulaAuth Device",isPresented:Binding(get:{model.error != nil},set:{if !$0 { model.error=nil }})) { Button("OK") { model.error=nil } } message:{Text(model.error ?? "")}
        .alert("Код из письма Steam",isPresented:$model.needsEmailCode) {
            TextField("Код",text:$email).textInputAutocapitalization(.characters)
            Button("Продолжить") { model.finishEmail(email); email="" }
            Button("Отмена",role:.cancel) { model.finishEmail(nil); email="" }
        } message:{Text("Введите код, отправленный Steam на вашу почту.")}
        .confirmationDialog("Удалить аккаунт с этого iPhone?",isPresented:Binding(get:{deleteID != nil},set:{if !$0 { deleteID=nil }}),titleVisibility:.visible) {
            Button("Удалить локальную копию",role:.destructive) { if let id=deleteID { model.remove(id) }; deleteID=nil }
        } message:{Text("Привязка Steam Guard в Steam не изменится.")}
    }
}

struct ImportView:View {
    @EnvironmentObject var model:MobileModel
    @Environment(\.dismiss) var dismiss
    @State private var scanner=false
    @State private var picker=false
    @State private var code=""
    var body:some View {
        NavigationStack {
            Form {
                Section("Автоматический перенос") {
                    Text("На ПК нажмите «Передать на iPhone», выберите поля и создайте QR-код. Он действует 5 минут. Части загружаются по отдельности с открытого хоста или по Wi‑Fi, проверяются и сгорают после чтения; аккаунты добавятся автоматически.")
                    Button { scanner=true } label:{Label("Сканировать QR с ПК",systemImage:"qrcode.viewfinder")}.disabled(model.busy)
                    if model.busy {
                        ProgressView(model.note ?? "Получение частей…")
                        Button("Отменить передачу",role:.cancel) { model.cancelTransfer() }
                    }
                }
                Section("Ручной импорт") {
                    Text("Эти варианты нужны только если QR недоступен.").font(.footnote).foregroundStyle(.secondary)
                    SecureField("Код передачи",text:$code).textInputAutocapitalization(.never).autocorrectionDisabled()
                    Button("Принять код") { model.scan(code); code="" }.disabled(code.isEmpty || model.busy)
                    Button("Выбрать файлы или архив") { picker=true }.disabled(model.busy)
                }
                if let note=model.note { Section { Text(note).font(.footnote) } }
            }.navigationTitle("Импорт с ПК")
            .toolbar { ToolbarItem(placement:.cancellationAction) { Button("Закрыть") { dismiss() } } }
            .sheet(isPresented:$scanner) {
                NavigationStack {
                    QRScanner { value in scanner=false; model.scan(value); dismiss() }
                        .navigationTitle("QR с компьютера")
                        .toolbar { ToolbarItem(placement:.cancellationAction) { Button("Отмена") { scanner=false } } }
                }
            }
            .fileImporter(isPresented:$picker,allowedContentTypes:[.data,.json,.zip],allowsMultipleSelection:true) { result in
                switch result { case .success(let urls):model.importFiles(urls); dismiss(); case .failure(let error):model.error=error.localizedDescription }
            }
        }
    }
}

struct ImportPreview:View {
    @EnvironmentObject var model:MobileModel
    @Environment(\.dismiss) var dismiss
    var body:some View {
        NavigationStack {
            List {
                Section {
                    Text("Аккаунтов: \(model.staged.count). Существующие аккаунты с тем же SteamID будут обновлены. Импорт применится только после подтверждения.")
                    let passwords=model.staged.filter{$0.password != nil}.count
                    if passwords > 0 { Text("Сохранённых паролей Steam: \(passwords).").foregroundStyle(.orange) }
                }
                ForEach(model.staged) { account in VStack(alignment:.leading) { Text(account.name); Text(account.steamID).font(.caption).foregroundStyle(.secondary) } }
            }.navigationTitle("Проверка импорта")
            .toolbar {
                ToolbarItem(placement:.cancellationAction) { Button("Отмена") { model.staged=[]; dismiss() } }
                ToolbarItem(placement:.confirmationAction) { Button("Импортировать") { model.applyImport(); dismiss() } }
            }
        }
    }
}

struct AccountView:View {
    let id:UUID
    @EnvironmentObject var model:MobileModel
    @State private var password=""
    @State private var savePassword=true
    @State private var pending:Confirmation?
    var body:some View {
        Group {
            if let account=model.account(id) {
                List {
                    Section("Steam Guard") {
                        TimelineView(.periodic(from:.now,by:1)) { _ in
                            let time=model.api.steamTime()
                            let code=(try? SteamGuard.code(secret:account.sharedSecret,time:time)) ?? "—"
                            VStack(spacing:12) {
                                Text(code).font(.system(size:42,weight:.bold,design:.monospaced)).tracking(5).frame(maxWidth:.infinity)
                                ProgressView(value:Double(30-time%30),total:30).tint(.indigo)
                                HStack { Text("Следующий код через \(30-time%30) с").font(.caption).foregroundStyle(.secondary); Spacer(); Button("Копировать") { UIPasteboard.general.setItems([[UIPasteboard.typeAutomatic:code]],options:[.localOnly:true,.expirationDate:Date().addingTimeInterval(30)]) } }
                            }.padding(.vertical,8)
                        }
                    }
                    Section("Сессия и пароль Steam") {
                        Text(account.password == nil ? "Пароль не сохранён. Истёкшую сессию можно обновить вручную." : "Пароль сохранён с шифрованием. Повторный вход выполняется при обновлении сессии, пока приложение открыто.").font(.footnote)
                        SecureField("Пароль Steam",text:$password).textContentType(.password)
                        Toggle("Сохранять на этом iPhone",isOn:$savePassword)
                        Button("Войти / обновить сессию") { let entered=password; password=""; model.login(id,password:entered,save:savePassword) }.disabled(password.isEmpty || model.busy)
                        if account.password != nil { Button("Забыть сохранённый пароль",role:.destructive) { model.savePassword("",id:id) } }
                    }
                    if account.identitySecret.isEmpty {
                        Section("Подтверждения Steam") {
                            Text("Этот аккаунт передан только для кодов: identity_secret отсутствует, подтверждения в Steam недоступны.").font(.footnote).foregroundStyle(.secondary)
                        }
                    } else {
                        Section("Подтверждения Steam") {
                            Button("Обновить список") { model.loadConfirmations(id) }.disabled(model.busy)
                            if model.busy { ProgressView() }
                            if let note=model.note { Text(note).font(.footnote).foregroundStyle(.secondary) }
                            ForEach(model.confirmations[id] ?? []) { confirmation in
                                Button { pending=confirmation } label:{
                                    VStack(alignment:.leading,spacing:6) {
                                        Text(confirmation.headline).font(.headline).foregroundStyle(.primary)
                                        ForEach(Array(confirmation.summary.enumerated()),id:\.offset) { _,line in Text(line).foregroundStyle(.secondary) }
                                        ForEach(Array(confirmation.warnings.enumerated()),id:\.offset) { _,line in Text(line).foregroundStyle(.orange) }
                                    }.padding(.vertical,4)
                                }.disabled(model.busy)
                            }
                        }
                    }
                }.navigationTitle(account.name)
                .task(id:id) { try? await model.api.synchronizeTime() }
                .confirmationDialog(pending?.headline ?? "Подтверждение Steam",isPresented:Binding(get:{pending != nil},set:{if !$0 { pending=nil }}),titleVisibility:.visible) {
                    Button("Подтвердить в Steam") { if let item=pending { model.respond(item,id:id,allow:true) }; pending=nil }
                    Button("Отклонить в Steam",role:.destructive) { if let item=pending { model.respond(item,id:id,allow:false) }; pending=nil }
                    Button("Отмена",role:.cancel) { pending=nil }
                } message:{Text((pending?.summary ?? []).joined(separator:"\n"))}
            } else { ContentUnavailableView("Аккаунт недоступен",systemImage:"lock.fill") }
        }
    }
}
#endif
