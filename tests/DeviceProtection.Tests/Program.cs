using System.Text;
using NebulaAuth.Model.Mafiles.Protection;
using NebulaAuth.NebulaLink.Credentials;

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
    await Throws(() => new DeviceStorageProtection(foreign, vault).EnableAsync("wrong-password"), "wrong master password rejected");
    Check(unchanged.SequenceEqual(File.ReadAllBytes(layout.StateFile)) && !bound.IsConfigured && vault.Values.Count == 0,
        "failed migration rolls back descriptor and new system credential");
    foreign.Lock();
    // Cross-language fixture contains made-up public test material only.
    var fixtureJson = "{\"account_name\":\"fixture-account\",\"shared_secret\":\"AAECAwQFBgcICQoLDA0ODxAREhM=\",\"identity_secret\":\"AAECAwQFBgcICQoLDA0ODxAREhM=\",\"device_id\":\"android:11111111-2222-3333-4444-555555555555\",\"steamid\":\"76561198000000000\"}";
    using var package = NebulaAuth.Model.MobileTransfer.TransferArchive.Create([
        new NebulaAuth.Model.MobileTransfer.TransferMafile("fixture.maFile",fixtureJson,"fixture-password")]);
    var fixtures=Path.GetFullPath("ios/Tests/NebulaCoreTests/Fixtures");
    Directory.CreateDirectory(fixtures);
    if (Environment.GetEnvironmentVariable("NEBULA_REGENERATE_FIXTURES") == "1" || !File.Exists(Path.Combine(fixtures,"desktop-transfer.zip")))
    {
        File.WriteAllBytes(Path.Combine(fixtures,"desktop-transfer.zip"),package.Archive);
        File.WriteAllText(Path.Combine(fixtures,"desktop-transfer-code.txt"),package.Ticket());
    }
    Check(!Encoding.UTF8.GetString(package.Archive).Contains("fixture-password"),"transfer archive contains ciphertext only");
    using var http = new HttpClient(new HttpClientHandler { UseProxy=false });
    var address=NebulaAuth.Model.MobileTransfer.LocalTransferServer.LocalAddresses().FirstOrDefault();
    if (address != null)
    {
        using var server=new NebulaAuth.Model.MobileTransfer.LocalTransferServer(address,package.Archive);
        var received=await http.GetByteArrayAsync(server.DownloadUrl);
        await server.Completion;
        Check(received.SequenceEqual(package.Archive) && server.WasDownloaded,"LAN transfer serves the exact encrypted archive");
        await Throws(()=>http.GetByteArrayAsync(server.DownloadUrl),"one-time LAN server closes after download");
    }
    if (Environment.GetEnvironmentVariable("NEBULA_TEST_SYSTEM_VAULT") == "1")
    {
        var realLayout=StorageLayout.ForFolder(Path.Combine(root,"real-system-vault"));
        Directory.CreateDirectory(realLayout.Root);
        foreach (var dir in realLayout.AccountDirectories) Directory.CreateDirectory(dir);
        var real=new MafileStorageService(realLayout); real.LoadState(); await real.PrepareAsync();
        real.WriteAccountFile(realLayout.MafilesDirectory,"fixture.maFile",Encoding.UTF8.GetBytes(fixtureJson));
        var device=DeviceStorageProtection.For(real);
        await device.EnableAsync(null); real.Passwords!.Set("fixture-account","system-vault-test"); real.Lock();
        real.LoadState(); Check(await device.TryUnlockAsync(),"real OS vault unlocks test storage after restart");
        await real.PrepareAsync();
        Check(real.Passwords!.Get("fixture-account") == "system-vault-test","real OS vault preserves saved Steam passwords");
        await real.DisableEncryptionAsync(); await device.RemoveDescriptorAsync();
        Check(!device.IsConfigured,"real OS test credential cleaned up");
    }
    Console.WriteLine("All device-protection integration checks passed.");
}
finally { Directory.Delete(root, true); }

static void Check(bool value, string message) { if (!value) throw new Exception("FAIL: " + message); Console.WriteLine("PASS: " + message); }
static async Task Throws(Func<Task> action, string message) { try { await action(); } catch { Console.WriteLine("PASS: " + message); return; } throw new Exception("FAIL: " + message); }
sealed class FakeVault : IDeviceCredentialStore
{
    public Dictionary<Guid,string> Values { get; } = new();
    public string Kind => IDeviceCredentialStore.KIND_OS;
    public string DisplayName => "Test vault";
    public Task<bool> ProbeAsync() => Task.FromResult(true);
    public Task SaveAsync(Guid id, string credential) { Values[id]=credential; return Task.CompletedTask; }
    public Task<string?> LoadAsync(Guid id) => Task.FromResult(Values.GetValueOrDefault(id));
    public Task DeleteAsync(Guid id) { Values.Remove(id); return Task.CompletedTask; }
}
