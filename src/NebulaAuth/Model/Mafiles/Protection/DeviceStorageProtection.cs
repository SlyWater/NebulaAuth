using System;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using NebulaAuth.NebulaLink.Credentials;

namespace NebulaAuth.Model.Mafiles.Protection;

/// <summary>
/// Uses the existing encrypted storage, with a random wrapping password held exclusively by the OS vault.
/// The public descriptor contains only an item ID and a fingerprint for interrupted setup recovery.
/// No machine identifier, password or key is written next to the accounts.
/// </summary>
public sealed class DeviceStorageProtection(MafileStorageService storage, IDeviceCredentialStore? vault)
{
    public const string FileName = "device-protection.json";
    private string DescriptorPath => Path.Combine(storage.Layout.Root, FileName);
    private sealed record Descriptor(int Version, Guid CredentialId, string PreviousStateHash);

    public static DeviceStorageProtection For(MafileStorageService storage) =>
        new(storage, OperatingSystem.IsLinux()
            ? new LibSecretCredentialStore("NebulaAuth device-protected accounts")
            : DeviceCredentialStoreSelector.CreateOsStore());

    public bool IsConfigured => File.Exists(DescriptorPath);
    public bool IsActive => storage.Mode != StorageMode.Plain && ReadDescriptor() is { } d &&
                            d.PreviousStateHash != StateHash();

    private string StateHash() => File.Exists(storage.Layout.StateFile)
        ? Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(storage.Layout.StateFile)))
        : "missing";

    private Descriptor? ReadDescriptor()
    {
        if (!IsConfigured) return null;
        var d = JsonSerializer.Deserialize<Descriptor>(File.ReadAllBytes(DescriptorPath));
        if (d is not { Version: 1 } || d.CredentialId == Guid.Empty || string.IsNullOrEmpty(d.PreviousStateHash))
            throw new InvalidDataException("Invalid device protection descriptor. No account files were changed.");
        return d;
    }

    private IDeviceCredentialStore RequireVault() => vault ?? throw new InvalidOperationException(
        "System secret storage is unavailable on this platform. Device protection cannot be used.");

    private async Task<string> LoadSecretAsync(Descriptor descriptor)
    {
        var secret = await RequireVault().LoadAsync(descriptor.CredentialId).ConfigureAwait(false);
        if (string.IsNullOrEmpty(secret)) throw new InvalidOperationException(
            "The system key for these accounts is missing. Unlock the original user's keyring on the original system. " +
            "Copying the NebulaAuth data folder to another system does not transfer its key.");
        return secret;
    }

    public async Task<bool> TryUnlockAsync()
    {
        var descriptor = ReadDescriptor();
        if (!storage.RequiresUnlock || descriptor == null) return false;
        // Setup was interrupted before the storage state changed: the previous master password still applies.
        if (descriptor.PreviousStateHash == StateHash()) return false;
        var secret = await LoadSecretAsync(descriptor).ConfigureAwait(false);
        try
        {
            await Task.Run(() => storage.Unlock(secret)).ConfigureAwait(false);
            return true;
        }
        catch (StorageAccessException ex) when (ex.Error == StorageAccessError.WrongPassword)
        {
            // A switch back to a user password may have committed just before a crash; allow that password prompt.
            return false;
        }
    }

    public async Task<StorageOperationResult> EnableAsync(string? currentPassword,
        IProgress<StorageProgress>? progress = null)
    {
        if (storage.Mode is not (StorageMode.Plain or StorageMode.Encrypted))
            throw new InvalidOperationException("Finish the current storage operation first.");
        if (IsActive) throw new InvalidOperationException("Device protection is already enabled.");
        if (storage.IsEncrypted && string.IsNullOrEmpty(currentPassword))
            throw new InvalidOperationException("Enter the current master password to change protection.");
        if (IsConfigured) await RemoveDescriptorAsync().ConfigureAwait(false);
        var target = RequireVault();
        if (!await target.ProbeAsync().ConfigureAwait(false))
            throw new InvalidOperationException("Unlock the system keyring before enabling device protection.");

        var random = RandomNumberGenerator.GetBytes(32);
        var secret = Convert.ToBase64String(random);
        CryptographicOperations.ZeroMemory(random);
        var descriptor = new Descriptor(1, Guid.NewGuid(), StateHash());
        await target.SaveAsync(descriptor.CredentialId, secret).ConfigureAwait(false);
        if (await target.LoadAsync(descriptor.CredentialId).ConfigureAwait(false) != secret)
            throw new InvalidOperationException("The system key could not be verified. Account files were not changed.");
        // Publish the non-secret locator BEFORE changing the wrapped key: after a crash it can still be found.
        try
        {
            AtomicFile.Write(DescriptorPath, JsonSerializer.SerializeToUtf8Bytes(descriptor), false);
        }
        catch
        {
            await target.DeleteAsync(descriptor.CredentialId).ConfigureAwait(false);
            throw;
        }

        try
        {
            if (storage.Mode == StorageMode.Plain)
                return await storage.EnableEncryptionAsync(secret, progress).ConfigureAwait(false);
            await storage.ChangeMasterPasswordAsync(currentPassword!, secret).ConfigureAwait(false);
            return new StorageOperationResult { Completed = true, ModeAfter = storage.Mode };
        }
        catch
        {
            // Never remove the only key once the new state has committed, including an incomplete file conversion.
            if (descriptor.PreviousStateHash == StateHash())
                await RemoveDescriptorAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async Task ChangeToPasswordAsync(string newPassword)
    {
        var descriptor = ReadDescriptor() ?? throw new InvalidOperationException("No device protection configured.");
        var secret = await LoadSecretAsync(descriptor).ConfigureAwait(false);
        await storage.ChangeMasterPasswordAsync(secret, newPassword).ConfigureAwait(false);
        await RemoveDescriptorAsync().ConfigureAwait(false);
    }

    /// <summary>Call only after switching to a user password, or after decryption completed.</summary>
    public async Task RemoveDescriptorAsync()
    {
        var descriptor = ReadDescriptor();
        if (descriptor == null) return;
        // Remove the locator first: a failed vault deletion can leave an unused item, never an unusable storage.
        File.Delete(DescriptorPath);
        try { await RequireVault().DeleteAsync(descriptor.CredentialId).ConfigureAwait(false); }
        catch (Exception ex) { Shell.Logger.Warn(ex, "Unused device-protection credential could not be removed from the system vault"); }
    }
}
