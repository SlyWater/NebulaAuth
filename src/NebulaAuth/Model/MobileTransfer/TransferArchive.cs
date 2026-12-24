using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace NebulaAuth.Model.MobileTransfer;

public sealed record TransferMafile(string Name, string Json, string? Password = null);
public sealed class TransferPackage(byte[] archive, byte[] key) : IDisposable
{
    public byte[] Archive { get; } = archive;
    public byte[] Key { get; } = key;
    public string KeyText => TransferArchive.Base64Url(Key);
    public string Digest => Convert.ToHexString(SHA256.HashData(Archive)).ToLowerInvariant();
    public string Ticket(string? downloadUrl = null) => "nebula-device://" + (downloadUrl == null ? "import" : "transfer") +
        "?key=" + KeyText + "&sha256=" + Digest +
        (downloadUrl == null ? "" : "&url=" + Uri.EscapeDataString(downloadUrl));
    public void Dispose() => CryptographicOperations.ZeroMemory(Key);
}

/// <summary>Versioned, authenticated transfer ZIP; its 256-bit key travels separately in a QR code or manual code.</summary>
public static class TransferArchive
{
    public const int MaximumSize = 16 * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    public static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static TransferPackage Create(IEnumerable<TransferMafile> source)
    {
        var entries = source.ToArray();
        if (entries.Length is 0 or > 1000) throw new InvalidOperationException("Select between 1 and 1000 accounts.");
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(new { version = 1, mafiles = entries }, JsonOptions);
        if (plaintext.Length > MaximumSize - 4096) throw new InvalidOperationException("Transfer exceeds the 16 MB limit.");
        var manifest = JsonSerializer.SerializeToUtf8Bytes(new { format = "nebula-transfer", version = 1,
            cipher = "AES-256-GCM", accountCount = entries.Length }, JsonOptions);
        var key = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, manifest);
            using var output = new MemoryStream();
            using (var zip = new ZipArchive(output, ZipArchiveMode.Create, true))
            {
                Write("manifest.json", manifest);
                Write("payload.bin", nonce.Concat(ciphertext).Concat(tag).ToArray());
                void Write(string name, byte[] bytes)
                {
                    using var stream = zip.CreateEntry(name, CompressionLevel.NoCompression).Open();
                    stream.Write(bytes);
                }
            }
            return new TransferPackage(output.ToArray(), key);
        }
        catch { CryptographicOperations.ZeroMemory(key); throw; }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }
}
