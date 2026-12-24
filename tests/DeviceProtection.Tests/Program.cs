using System.Net;
using System.Text;
using System.Text.Json;
using NebulaAuth.Model.Mafiles.Protection;
using NebulaAuth.Model.MobileTransfer;
using NebulaAuth.NebulaLink.Credentials;
using Newtonsoft.Json.Linq;

var root = Path.Combine(Path.GetTempPath(), "nebula-device-test-" + Guid.NewGuid());
Directory.CreateDirectory(root);
try
{
    var layout = StorageLayout.ForFolder(root);
    foreach (var dir in layout.AccountDirectories) Directory.CreateDirectory(dir);
    var storage = new MafileStorageService(layout);
    storage.LoadState();
    await storage.PrepareAsync();
    var content = Encoding.UTF8.GetBytes("{\"account_name\":\"test-account\",\"shared_secret\":\"dGVzdC1zZWNyZXQ=\",\"identity_secret\":\"dGVzdC1pZGVudGl0eQ==\",\"device_id\":\"android:11111111-2222-3333-4444-555555555555\",\"revocation_code\":\"R12345\",\"steamid\":\"76561198000000000\"}");
    storage.WriteAccountFile(layout.MafilesDirectory, "test.maFile", content);
    storage.WriteAccountFile(layout.BackupDirectory, "test.maFile", content);
    var vault = new FakeVault();
    var protection = new DeviceStorageProtection(storage, vault);
    var result = await protection.EnableAsync(null);
    Console.WriteLine("Skipped: " + string.Join("; ", result.Skipped));
    Check(result.Completed && protection.IsActive, "device protection enabled");
    Check(!File.Exists(Path.Combine(layout.MafilesDirectory, "test.maFile")), "plain mafile removed");
    Check(storage.Passwords != null, "password saving available without user master password");
    storage.Passwords!.Set("test-account", "secret-password");
    foreach (var file in Directory.GetFiles(root, "*", SearchOption.AllDirectories))
    {
        var text = Encoding.UTF8.GetString(File.ReadAllBytes(file));
        Check(!text.Contains("dGVzdC1zZWNyZXQ=") && !text.Contains("secret-password"), "no plaintext secrets: " + Path.GetFileName(file));
        foreach (var secret in vault.Values.Values) Check(!text.Contains(secret), "system secret not exported to files");
    }
    storage.Lock();
    var reopened = new MafileStorageService(layout);
    reopened.LoadState();
    Check(await new DeviceStorageProtection(reopened, vault).TryUnlockAsync(), "same vault reopens storage");
    await reopened.PrepareAsync();
    Check(reopened.Passwords!.Get("test-account") == "secret-password", "saved passwords survive restart");
    var ownFile = reopened.EnumerateLoadableMafiles(layout.MafilesDirectory).Single();
    Check(reopened.ReadFile(ownFile.Path).SequenceEqual(content), "mafile round trip");
    reopened.Lock();
    var foreign = new MafileStorageService(layout);
    foreign.LoadState();
    var before = File.ReadAllBytes(layout.StateFile);
    await Throws(() => new DeviceStorageProtection(foreign, new FakeVault()).TryUnlockAsync(), "foreign vault cannot unlock");
    Check(!foreign.IsUnlocked && before.SequenceEqual(File.ReadAllBytes(layout.StateFile)), "foreign unlock leaves storage untouched");
    Check(await new DeviceStorageProtection(foreign, vault).TryUnlockAsync(), "original vault still works");
    await foreign.PrepareAsync();
    var bound = new DeviceStorageProtection(foreign, vault);
    await bound.ChangeToPasswordAsync("new-user-password");
    Check(!bound.IsConfigured && vault.Values.Count == 0, "switch to user password removes system credential");
    foreign.Lock();
    foreign.LoadState();
    foreign.Unlock("new-user-password");
    Check(foreign.IsUnlocked, "user password mode works after switch");
    // Wrong existing master password must neither change state nor leave a false device binding.
    var unchanged = File.ReadAllBytes(layout.StateFile);
    await Throws(() => new DeviceStorageProtection(foreign, new FakeVault()).EnableAsync("wrong-password"), "wrong master password rejected");
    Check(unchanged.SequenceEqual(File.ReadAllBytes(layout.StateFile)) && !bound.IsConfigured && vault.Values.Count == 0,
        "failed migration rolls back descriptor and new system credential");
    foreign.Lock();

    // ---------------------------------------------------------------------------------------------
    // Multi-part transfer ("Nebula Drop v2"). Fixtures contain made-up public test material only.
    // ---------------------------------------------------------------------------------------------
    var fixtureJson = "{\"account_name\":\"fixture-account\",\"shared_secret\":\"AAECAwQFBgcICQoLDA0ODxAREhM=\",\"identity_secret\":\"AAECAwQFBgcICQoLDA0ODxAREhM=\",\"revocation_code\":\"R-12345\",\"device_id\":\"android:11111111-2222-3333-4444-555555555555\",\"steamid\":\"76561198000000000\",\"Session\":{\"AccessToken\":\"fixture-access\",\"RefreshToken\":\"fixture-refresh\"}}";
    var codesFiltered = TransferMafileFilter.Apply(fixtureJson, TransferProfile.CodesOnly);
    var codesJson = JObject.Parse(codesFiltered);
    Check(codesJson["shared_secret"]?.ToString() == "AAECAwQFBgcICQoLDA0ODxAREhM=" && codesJson["device_id"] != null,
        "codes-only keeps shared_secret and basic identity fields");
    Check(codesJson["identity_secret"] == null && codesJson["revocation_code"] == null && codesJson["Session"] == null,
        "codes-only strips identity_secret, revocation_code and session");
    Check(TransferMafileFilter.Apply(fixtureJson, TransferProfile.Full) == fixtureJson, "full profile keeps the original maFile intact");

    var future = DateTimeOffset.UtcNow.AddDays(365);
    using var fullDrop = TransferDrop.Prepare([new TransferSourceAccount("fixture.maFile", fixtureJson, "fixture-password")],
        TransferProfile.Full, includePasswords: true, expiresAt: future);
    fullDrop.AttachUploads(Enumerable.Range(0, fullDrop.PartCount)
        .Select(i => new DropPartUpload(i, $"https://paste.test/raw/full{i}")).ToArray());
    var fullTicketText = fullDrop.Ticket!;
    var fullTicket = TransferDropTicket.Parse(fullTicketText);
    Check(fullTicket.Parts.Count == 3 && fullTicket.Profile == TransferProfile.Full && fullTicket.IncludesPasswords,
        "ticket encodes three parts, profile and password flag");
    Check(!fullTicketText.Contains("fixture-account") && !fullTicketText.Contains("fixture-password") && !fullTicketText.Contains("shared_secret"),
        "ticket contains no plaintext account data");
    var fullContents = Enumerable.Range(0, fullDrop.PartCount).ToDictionary(i => i, i => fullDrop.PartContent(i));
    Check(fullContents.Values.All(text => !text.Contains("fixture-account") && !text.Contains("fixture-password")),
        "encrypted parts contain no plaintext");
    var restoredFull = TransferDropRestore.Restore(fullTicket, fullContents);
    Check(restoredFull.Count == 1 && restoredFull[0].Name == "fixture.maFile" && restoredFull[0].Password == "fixture-password" &&
          restoredFull[0].MafileJson == fixtureJson, "all parts reconstruct the exact full maFile and password");
    ThrowsSync(() => TransferDropRestore.Restore(fullTicket, new Dictionary<int, string> { [0] = fullContents[0] }),
        "a single part alone cannot be restored");
    ThrowsSync(() => TransferDropRestore.Restore(fullTicket, new Dictionary<int, string>
    {
        [0] = fullContents[0], [1] = fullContents[1]
    }), "parts without the last one reveal nothing");
    var tampered = fullContents[1].ToCharArray();
    tampered[12] = tampered[12] == 'A' ? 'B' : 'A';
    ThrowsSync(() => TransferDropRestore.Restore(fullTicket, new Dictionary<int, string>
    {
        [0] = fullContents[0], [1] = new string(tampered), [2] = fullContents[2]
    }), "tampered part fails authentication");

    using var codesDrop = TransferDrop.Prepare([new TransferSourceAccount("fixture.maFile", fixtureJson, "fixture-password")],
        TransferProfile.CodesOnly, includePasswords: false, expiresAt: future);
    codesDrop.AttachUploads(Enumerable.Range(0, codesDrop.PartCount)
        .Select(i => new DropPartUpload(i, $"https://paste.test/raw/codes{i}")).ToArray());
    var codesTicketText = codesDrop.Ticket!;
    var codesTicket = TransferDropTicket.Parse(codesTicketText);
    Check(codesTicket.Profile == TransferProfile.CodesOnly && !codesTicket.IncludesPasswords, "codes-only ticket flags are compact");
    var codesContents = Enumerable.Range(0, codesDrop.PartCount).ToDictionary(i => i, i => codesDrop.PartContent(i));
    var restoredCodes = TransferDropRestore.Restore(codesTicket, codesContents);
    var strippedJson = JObject.Parse(restoredCodes[0].MafileJson);
    Check(restoredCodes[0].Password == null && strippedJson["identity_secret"] == null && strippedJson["revocation_code"] == null &&
          strippedJson["shared_secret"] != null, "codes-only transfer omits identity_secret, revocation_code and password");

    using var expiredDrop = TransferDrop.Prepare([new TransferSourceAccount("fixture.maFile", fixtureJson, null)],
        TransferProfile.Full, includePasswords: false, expiresAt: DateTimeOffset.UtcNow.AddHours(-1));
    expiredDrop.AttachUploads(Enumerable.Range(0, expiredDrop.PartCount)
        .Select(i => new DropPartUpload(i, $"https://paste.test/raw/expired{i}")).ToArray());
    var expiredTicketText = expiredDrop.Ticket!;
    ThrowsSync(() => TransferDropRestore.Restore(TransferDropTicket.Parse(expiredTicketText),
        Enumerable.Range(0, expiredDrop.PartCount).ToDictionary(i => i, i => expiredDrop.PartContent(i))),
        "expired ticket is rejected");

    var fixtures = Path.GetFullPath("ios/Tests/NebulaCoreTests/Fixtures");
    Directory.CreateDirectory(fixtures);
    if (Environment.GetEnvironmentVariable("NEBULA_REGENERATE_FIXTURES") == "1" || !File.Exists(Path.Combine(fixtures, "desktop-drop-ticket.txt")))
    {
        foreach (var old in new[] { "desktop-transfer.zip", "desktop-transfer.zip.b64", "desktop-transfer-code.txt" })
        {
            var path = Path.Combine(fixtures, old);
            if (File.Exists(path)) File.Delete(path);
        }
        File.WriteAllText(Path.Combine(fixtures, "desktop-drop-ticket.txt"), fullTicketText);
        for (var i = 0; i < fullDrop.PartCount; i++) File.WriteAllText(Path.Combine(fixtures, $"desktop-drop-part-{i}.txt"), fullContents[i]);
        File.WriteAllText(Path.Combine(fixtures, "desktop-drop-codes-ticket.txt"), codesTicketText);
        for (var i = 0; i < codesDrop.PartCount; i++) File.WriteAllText(Path.Combine(fixtures, $"desktop-drop-codes-part-{i}.txt"), codesContents[i]);
        File.WriteAllText(Path.Combine(fixtures, "expired-drop-ticket.txt"), expiredTicketText);
    }

    using var http = new HttpClient(new HttpClientHandler { UseProxy = false });
    var address = LocalNetworkDropChannel.LocalAddresses().FirstOrDefault();
    if (address != null)
    {
        var lanDrop = TransferDrop.Prepare([new TransferSourceAccount("fixture.maFile", fixtureJson, "fixture-password")],
            TransferProfile.Full, true);
        var lanChannel = new LocalNetworkDropChannel(address);
        await using var lanSession = new TransferDropSession(lanDrop, lanChannel);
        await lanSession.StartAsync();
        var lanTicket = TransferDropTicket.Parse(lanSession.Ticket);
        var lanParts = new Dictionary<int, string>();
        foreach (var part in lanTicket.Parts)
        {
            var body = await http.GetStringAsync(part.Url);
            lanParts[part.Index] = body;
            Check(body == lanDrop.PartContent(part.Index), $"LAN part {part.Index} served exactly once");
        }
        await WaitFor(() => lanSession.Progress.Completed, TimeSpan.FromSeconds(4), "LAN session reports complete download");
        Check(lanSession.Progress.ConsumedParts == 3 && lanSession.Progress.DownloadedAt != null, "LAN real tracking records all parts and time");
        var lanRestored = TransferDropRestore.Restore(lanTicket, lanParts);
        Check(lanRestored.Count == 1 && lanRestored[0].Name == "fixture.maFile", "LAN parts reconstruct the account");
        var second = await http.GetAsync(lanTicket.Parts[0].Url);
        Check(!second.IsSuccessStatusCode, "burned LAN part cannot be downloaded twice");
    }

    await using (var mock = new MockVoidPasteServer())
    {
        var openDrop = TransferDrop.Prepare([new TransferSourceAccount("fixture.maFile", fixtureJson, "fixture-password")],
            TransferProfile.Full, true);
        var openChannel = new VoidPasteDropChannel(new Uri(mock.BaseUrl));
        await using var openSession = new TransferDropSession(openDrop, openChannel);
        await openSession.StartAsync();
        var openTicket = TransferDropTicket.Parse(openSession.Ticket);
        Check(openTicket.Parts.Count == 3 && openTicket.Parts.All(p => p.Url.StartsWith("https://paste.test/raw/", StringComparison.Ordinal)),
            "open host upload returns HTTPS part URLs");
        Check(mock.Pastes.Count == 3 && mock.AllCreatesValid, "open host received three encrypted parts with burn-after-reading flags");
        var openParts = new Dictionary<int, string>();
        foreach (var part in openTicket.Parts)
        {
            var id = mock.Ids[part.Index];
            var body = await http.GetStringAsync(mock.BaseUrl + "raw/" + id);
            openParts[part.Index] = body;
            Check(body == openDrop.PartContent(part.Index), $"open host serves encrypted part {part.Index}");
        }
        Check(mock.Pastes.Values.All(p => !p.Alive), "reading a part burns it on the open host");
        var afterBurn = await http.GetAsync(mock.BaseUrl + "raw/" + mock.Ids[0]);
        Check(afterBurn.StatusCode == HttpStatusCode.Gone, "burned open-host part returns 410");
        await WaitFor(() => openSession.Progress.Completed, TimeSpan.FromSeconds(9), "open host tracking sees every part burned");
        Check(openSession.Progress.ConsumedParts == 3 && openSession.Progress.DownloadedAt != null, "open host records real download time");
        Check(mock.Deletes == 0, "burned parts need no deletion request");
        var openRestored = TransferDropRestore.Restore(openTicket, openParts);
        Check(openRestored.Count == 1 && openRestored[0].Password == "fixture-password", "open host parts reconstruct accounts");
    }

    await using (var mock = new MockVoidPasteServer())
    {
        var expiringDrop = TransferDrop.Prepare([new TransferSourceAccount("fixture.maFile", fixtureJson, null)],
            TransferProfile.Full, false, expiresAt: DateTimeOffset.UtcNow.AddSeconds(2));
        var expiringChannel = new VoidPasteDropChannel(new Uri(mock.BaseUrl));
        await using var expiringSession = new TransferDropSession(expiringDrop, expiringChannel);
        await expiringSession.StartAsync();
        await WaitFor(() => expiringSession.Progress.Expired, TimeSpan.FromSeconds(8), "session expires after its lifetime");
        Check(mock.Deletes == 3 && mock.AllDeletesAuthorized, "expired session deletes remaining parts with management tokens");
        Check(!expiringSession.Progress.Completed, "expired session is not reported as downloaded");
    }

    if (Environment.GetEnvironmentVariable("NEBULA_TEST_SYSTEM_VAULT") == "1")
    {
        var realLayout = StorageLayout.ForFolder(Path.Combine(root, "real-system-vault"));
        Directory.CreateDirectory(realLayout.Root);
        foreach (var dir in realLayout.AccountDirectories) Directory.CreateDirectory(dir);
        var real = new MafileStorageService(realLayout); real.LoadState(); await real.PrepareAsync();
        real.WriteAccountFile(realLayout.MafilesDirectory, "fixture.maFile", Encoding.UTF8.GetBytes(fixtureJson));
        var device = DeviceStorageProtection.For(real);
        await device.EnableAsync(null); real.Passwords!.Set("fixture-account", "system-vault-test"); real.Lock();
        real.LoadState(); Check(await device.TryUnlockAsync(), "real OS vault unlocks test storage after restart");
        await real.PrepareAsync();
        Check(real.Passwords!.Get("fixture-account") == "system-vault-test", "real OS vault preserves saved Steam passwords");
        await real.DisableEncryptionAsync(); await device.RemoveDescriptorAsync();
        Check(!device.IsConfigured, "real OS test credential cleaned up");
    }
    Console.WriteLine("All device-protection integration checks passed.");
}
finally { Directory.Delete(root, true); }

static void Check(bool value, string message) { if (!value) throw new Exception("FAIL: " + message); Console.WriteLine("PASS: " + message); }
static async Task Throws(Func<Task> action, string message) { try { await action(); } catch { Console.WriteLine("PASS: " + message); return; } throw new Exception("FAIL: " + message); }
static void ThrowsSync(Action action, string message) { try { action(); } catch { Console.WriteLine("PASS: " + message); return; } throw new Exception("FAIL: " + message); }
static async Task WaitFor(Func<bool> condition, TimeSpan timeout, string message)
{
    var deadline = DateTime.UtcNow + timeout;
    while (DateTime.UtcNow < deadline)
    {
        if (condition()) { Console.WriteLine("PASS: " + message); return; }
        await Task.Delay(50);
    }
    throw new Exception("FAIL: " + message);
}

sealed class FakeVault : IDeviceCredentialStore
{
    public Dictionary<Guid, string> Values { get; } = new();
    public string Kind => IDeviceCredentialStore.KIND_OS;
    public string DisplayName => "Test vault";
    public Task<bool> ProbeAsync() => Task.FromResult(true);
    public Task SaveAsync(Guid id, string credential) { Values[id] = credential; return Task.CompletedTask; }
    public Task<string?> LoadAsync(Guid id) => Task.FromResult(Values.GetValueOrDefault(id));
    public Task DeleteAsync(Guid id) { Values.Remove(id); return Task.CompletedTask; }
}

/// <summary>In-process stand-in for the VoidPaste API used to verify upload flags, burn-after-read, metadata tracking and cleanup.</summary>
sealed class MockVoidPasteServer : IAsyncDisposable
{
    public sealed class Paste { public bool Alive { get; set; } = true; public string Body = ""; public string Token = ""; }
    private readonly HttpListener _listener = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly object _gate = new();
    private readonly Dictionary<string, Paste> _pastes = new();
    private readonly List<string> _ids = new();
    private int _next;
    public string BaseUrl { get; }
    public bool AllCreatesValid { get; private set; } = true;
    public bool AllDeletesAuthorized { get; private set; } = true;
    public int Deletes { get; private set; }
    public IReadOnlyDictionary<string, Paste> Pastes => _pastes;
    public IReadOnlyList<string> Ids { get { lock (_gate) return _ids.ToArray(); } }

    public MockVoidPasteServer()
    {
        var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        BaseUrl = $"http://127.0.0.1:{port}/";
        _listener.Prefixes.Add(BaseUrl);
        _listener.Start();
        _ = Task.Run(LoopAsync);
    }

    private async Task LoopAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            HttpListenerContext context;
            try { context = await _listener.GetContextAsync(); }
            catch { break; }
            _ = Task.Run(() => HandleAsync(context));
        }
    }

    private async Task HandleAsync(HttpListenerContext context)
    {
        try
        {
            var request = context.Request;
            var path = request.Url?.AbsolutePath ?? "/";
            var response = context.Response;
            if (request.HttpMethod == "POST" && path == "/api/v1/pastes")
            {
                using var reader = new StreamReader(request.InputStream, Encoding.UTF8);
                var body = await reader.ReadToEndAsync();
                using var document = JsonDocument.Parse(body);
                var root = document.RootElement;
                var valid = request.Headers["X-VoidPaste-Anonymous"] == "true" &&
                            root.GetProperty("burn_after_reading").GetBoolean() &&
                            root.GetProperty("client_encrypted").GetBoolean() &&
                            root.GetProperty("expiration").GetString() == "5m" &&
                            root.TryGetProperty("encryption_meta", out var meta) && meta.GetProperty("alg").GetString() == "AES-256-GCM" &&
                            !string.IsNullOrEmpty(meta.GetProperty("iv").GetString());
                if (!valid) AllCreatesValid = false;
                string id, token;
                lock (_gate)
                {
                    id = "p" + (++_next);
                    token = "tok_" + id;
                    _pastes[id] = new Paste { Body = root.GetProperty("content").GetString() ?? "", Token = token };
                    _ids.Add(id);
                }
                var json = JsonSerializer.SerializeToUtf8Bytes(new
                {
                    management_token = token,
                    paste = new { id, raw_url = $"https://paste.test/raw/{id}" }
                });
                response.StatusCode = 201;
                response.ContentType = "application/json";
                await response.OutputStream.WriteAsync(json);
            }
            else if (request.HttpMethod == "GET" && path.StartsWith("/api/v1/pastes/", StringComparison.Ordinal) && path.EndsWith("/meta", StringComparison.Ordinal))
            {
                var id = path["/api/v1/pastes/".Length..^"/meta".Length];
                int code;
                lock (_gate)
                {
                    if (!_pastes.TryGetValue(id, out var paste)) code = 404;
                    else code = paste.Alive ? 200 : 410;
                }
                response.StatusCode = code;
                var bytes = Encoding.UTF8.GetBytes(code == 200 ? "{\"paste\":{}}" : "{\"error\":{\"code\":\"" + (code == 410 ? "burned" : "not_found") + "\"}}");
                response.ContentType = "application/json";
                await response.OutputStream.WriteAsync(bytes);
            }
            else if (request.HttpMethod == "GET" && path.StartsWith("/raw/", StringComparison.Ordinal))
            {
                var id = path["/raw/".Length..];
                string? body = null;
                lock (_gate)
                {
                    if (_pastes.TryGetValue(id, out var paste) && paste.Alive) { paste.Alive = false; body = paste.Body; }
                }
                if (body == null) response.StatusCode = 410;
                else
                {
                    response.StatusCode = 200;
                    response.ContentType = "text/plain; charset=utf-8";
                    var bytes = Encoding.UTF8.GetBytes(body);
                    await response.OutputStream.WriteAsync(bytes);
                }
            }
            else if (request.HttpMethod == "DELETE" && path.StartsWith("/api/v1/pastes/", StringComparison.Ordinal))
            {
                var id = path["/api/v1/pastes/".Length..];
                var authorized = false;
                lock (_gate)
                {
                    if (_pastes.TryGetValue(id, out var paste))
                    {
                        authorized = request.Headers["X-Paste-Management-Token"] == paste.Token;
                        if (authorized) paste.Alive = false;
                    }
                }
                if (!authorized) AllDeletesAuthorized = false;
                response.StatusCode = authorized ? 204 : 404;
                if (authorized) Deletes++;
            }
            else { response.StatusCode = 404; }
        }
        catch (Exception) { try { context.Response.StatusCode = 500; } catch (Exception) { } }
        finally { try { context.Response.Close(); } catch (Exception) { } }
    }

    public ValueTask DisposeAsync()
    {
        try { _stop.Cancel(); _listener.Stop(); _listener.Close(); } catch (Exception) { }
        _stop.Dispose();
        return ValueTask.CompletedTask;
    }
}
