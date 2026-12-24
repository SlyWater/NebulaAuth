using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Newtonsoft.Json.Linq;

namespace NebulaAuth.Model.MobileTransfer;

public enum TransferProfile
{
    /// <summary>Only the fields required for Steam Guard codes; no identity_secret, revocation_code or session.</summary>
    CodesOnly = 0,
    /// <summary>The complete maFile JSON, including identity_secret, revocation_code, session tokens and all other fields.</summary>
    Full = 1
}

public sealed record TransferSourceAccount(string Name, string MafileJson, string? Password = null);
public sealed record DropPartUpload(int Index, string Url, string? ManagementToken = null);

/// <summary>Custom encrypted multi-part transfer format (not a ZIP). Every constant here is mirrored in ios/Sources/NebulaCore/TransferImport.swift.</summary>
public static class TransferDropFormat
{
    public const string TicketPrefix = "nebula-device://drop?d=";
    public const string PayloadFormat = "nebula-drop";
    public const int PayloadVersion = 2;
    public const int MinimumParts = 3;
    public const int MaximumParts = 8;
    public const int MaximumPayloadBytes = 5_000_000;
    public const int MaximumUrlLength = 180;
    public const int MaxPartPlaintext = 700_000;
    private const int KeySize = 32;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    public static string Base64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Strict canonical base64url (no padding, no whitespace) shared by the ticket and every encrypted part.</summary>
    public static byte[] FromBase64Url(string text)
    {
        if (string.IsNullOrEmpty(text) || text.Length % 4 == 1) throw new FormatException("Некорректная кодировка base64url.");
        foreach (var c in text)
        {
            if (c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_') continue;
            throw new FormatException("Некорректная кодировка base64url.");
        }
        var value = text.Replace('-', '+').Replace('_', '/');
        value += new string('=', (4 - value.Length % 4) % 4);
        return Convert.FromBase64String(value);
    }

    public static string PayloadAad(byte[] dropId, long expiresAtUnix) =>
        "nebula-drop-v2|" + Convert.ToHexString(dropId).ToLowerInvariant() + "|" +
        expiresAtUnix.ToString(CultureInfo.InvariantCulture);

    public static string PartAad(byte[] dropId, long expiresAtUnix, int index, int count) =>
        "nebula-drop-part-v2|" + Convert.ToHexString(dropId).ToLowerInvariant() + "|" +
        expiresAtUnix.ToString(CultureInfo.InvariantCulture) + "|" +
        index.ToString(CultureInfo.InvariantCulture) + "|" + count.ToString(CultureInfo.InvariantCulture);

    public static bool IsPrivate(IPAddress address)
    {
        if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        var b = address.GetAddressBytes();
        return b[0] == 10 || b[0] == 192 && b[1] == 168 || b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 169 && b[1] == 254;
    }

    /// <summary>Open hosts must be HTTPS; plain HTTP is only accepted for a private LAN address.</summary>
    public static bool IsAllowedPartUrl(Uri uri, out string error)
    {
        error = string.Empty;
        if (!uri.IsAbsoluteUri || string.IsNullOrEmpty(uri.Host)) { error = "Адрес части должен быть абсолютным."; return false; }
        if (uri.UserInfo.Length > 0) { error = "Адрес части не должен содержать логин или пароль."; return false; }
        if (!string.IsNullOrEmpty(uri.Fragment)) { error = "Адрес части не должен содержать фрагмент."; return false; }
        if (!string.IsNullOrEmpty(uri.Query)) { error = "Адрес части не должен содержать параметры запроса."; return false; }
        if (uri.AbsoluteUri.Length > MaximumUrlLength) { error = "Адрес части слишком длинный для QR-кода."; return false; }
        if (uri.Scheme == Uri.UriSchemeHttps) return true;
        if (uri.Scheme == Uri.UriSchemeHttp && IPAddress.TryParse(uri.Host, out var ip) && IsPrivate(ip)) return true;
        error = "Открытые адреса разрешены только по HTTPS; HTTP допустим только в локальной сети.";
        return false;
    }

    internal static byte[][] Split(byte[] data, int count)
    {
        var result = new byte[count][];
        var baseSize = data.Length / count;
        var extra = data.Length % count;
        var offset = 0;
        for (var i = 0; i < count; i++)
        {
            var length = baseSize + (i < extra ? 1 : 0);
            result[i] = data.AsSpan(offset, length).ToArray();
            offset += length;
        }
        return result;
    }
}

/// <summary>Field selection for maFiles before encryption. Full keeps the original JSON byte-for-byte; CodesOnly strips everything except code generation fields.</summary>
public static class TransferMafileFilter
{
    private static readonly HashSet<string> CodeFields = new(StringComparer.Ordinal)
    {
        "sharedsecret", "accountname", "steamid", "deviceid"
    };

    public static string Apply(string mafileJson, TransferProfile profile)
    {
        if (string.IsNullOrWhiteSpace(mafileJson)) throw new InvalidOperationException("Пустой maFile.");
        if (profile == TransferProfile.Full) return mafileJson;
        JObject source;
        try { source = JObject.Parse(mafileJson); }
        catch (Exception ex) { throw new InvalidOperationException("Повреждённый maFile.", ex); }
        var result = new JObject();
        foreach (var property in source.Properties())
        {
            var normalized = property.Name.Replace("_", string.Empty).ToLowerInvariant();
            if (CodeFields.Contains(normalized)) result[property.Name] = property.Value.DeepClone();
        }
        if (!result.Properties().Any(p => p.Name.Replace("_", string.Empty).Equals("sharedsecret", StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("В maFile нет shared_secret — аккаунт нельзя передать без полного набора полей.");
        return result.ToString(Newtonsoft.Json.Formatting.None);
    }
}

/// <summary>
/// Encrypted multi-part drop. The payload is encrypted with a random master key. That key is split into N XOR shares:
/// every part carries one share; any subset of fewer than N parts leaves the master key uniformly random.
/// Each part is additionally encrypted with its own random key that travels only inside the QR ticket.
/// </summary>
public sealed class PreparedDrop : IDisposable
{
    private readonly byte[][] _keys;
    private readonly byte[][] _nonces;
    private readonly string[] _contents;
    private bool _disposed;

    public byte[] DropId { get; }
    public long ExpiresAtUnix { get; }
    public DateTimeOffset ExpiresAt => DateTimeOffset.FromUnixTimeSeconds(ExpiresAtUnix);
    public TransferProfile Profile { get; }
    public bool IncludesPasswords { get; }
    public int PartCount => _keys.Length;
    public IReadOnlyList<DropPartUpload> Uploads { get; private set; } = Array.Empty<DropPartUpload>();
    public string? Ticket { get; private set; }

    internal PreparedDrop(byte[] dropId, long expiresAtUnix, TransferProfile profile, bool includesPasswords,
        byte[][] keys, byte[][] nonces, string[] contents)
    {
        DropId = dropId;
        ExpiresAtUnix = expiresAtUnix;
        Profile = profile;
        IncludesPasswords = includesPasswords;
        _keys = keys;
        _nonces = nonces;
        _contents = contents;
    }

    public string PartContent(int index) => _contents[index];
    internal byte[] PartKey(int index) => _keys[index];
    internal byte[] PartNonce(int index) => _nonces[index];

    public void AttachUploads(IReadOnlyList<DropPartUpload> uploads)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (uploads.Count != PartCount) throw new InvalidOperationException("Опубликованы не все части передачи.");
        var ordered = uploads.OrderBy(u => u.Index).ToArray();
        for (var i = 0; i < PartCount; i++)
        {
            if (ordered[i].Index != i) throw new InvalidOperationException("Нарушен порядок частей передачи.");
            if (!Uri.TryCreate(ordered[i].Url, UriKind.Absolute, out var uri))
                throw new InvalidOperationException("Некорректный адрес части.");
            if (!TransferDropFormat.IsAllowedPartUrl(uri, out var urlError))
                throw new InvalidOperationException(string.IsNullOrEmpty(urlError) ? "Некорректный адрес части." : urlError);
        }

        using var buffer = new MemoryStream();
        buffer.Write("NBD2"u8);
        buffer.Write(DropId);
        Span<byte> eight = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(eight, ExpiresAtUnix);
        buffer.Write(eight);
        buffer.WriteByte((byte)PartCount);
        buffer.WriteByte((byte)((IncludesPasswords ? 1 : 0) | ((int)Profile << 1)));
        Span<byte> two = stackalloc byte[2];
        for (var i = 0; i < PartCount; i++)
        {
            var urlBytes = Encoding.UTF8.GetBytes(ordered[i].Url);
            if (urlBytes.Length > ushort.MaxValue) throw new InvalidOperationException("Адрес части слишком длинный.");
            BinaryPrimitives.WriteUInt16BigEndian(two, (ushort)urlBytes.Length);
            buffer.Write(two);
            buffer.Write(urlBytes);
            buffer.Write(_nonces[i]);
            buffer.Write(_keys[i]);
        }
        Ticket = TransferDropFormat.TicketPrefix + TransferDropFormat.Base64Url(buffer.GetBuffer().AsSpan(0, (int)buffer.Length));
        Uploads = ordered;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        foreach (var key in _keys) CryptographicOperations.ZeroMemory(key);
        foreach (var nonce in _nonces) CryptographicOperations.ZeroMemory(nonce);
        for (var i = 0; i < _contents.Length; i++) _contents[i] = string.Empty;
        Ticket = null;
    }
}

public static class TransferDrop
{
    private static readonly JsonSerializerOptions PayloadJson = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static PreparedDrop Prepare(IEnumerable<TransferSourceAccount> source, TransferProfile profile, bool includePasswords,
        DateTimeOffset? expiresAt = null)
    {
        var entries = source.Select(account => new DropAccount(
            account.Name,
            TransferMafileFilter.Apply(account.MafileJson, profile),
            includePasswords ? account.Password : null)).ToArray();
        if (entries.Length is 0 or > 1000) throw new InvalidOperationException("Выберите от 1 до 1000 аккаунтов.");
        var now = DateTimeOffset.UtcNow;
        var expiresUnix = (expiresAt ?? now.Add(TransferDropFormat.Lifetime)).ToUnixTimeSeconds();
        var payloadBytes = JsonSerializer.SerializeToUtf8Bytes(new DropPayload(
            TransferDropFormat.PayloadFormat, TransferDropFormat.PayloadVersion, now.ToUnixTimeSeconds(),
            profile == TransferProfile.Full ? "full" : "codes", includePasswords, entries), PayloadJson);
        try
        {
            if (payloadBytes.Length > TransferDropFormat.MaximumPayloadBytes)
                throw new InvalidOperationException("Слишком большой объём данных для передачи частями (максимум около 5 МБ).");

            var dropId = RandomNumberGenerator.GetBytes(16);
            var payloadKey = RandomNumberGenerator.GetBytes(32);
            var payloadNonce = RandomNumberGenerator.GetBytes(12);
            var ciphertext = new byte[payloadBytes.Length];
            var tag = new byte[16];
            try
            {
                using (var aes = new AesGcm(payloadKey, 16))
                    aes.Encrypt(payloadNonce, payloadBytes, ciphertext, tag,
                        Encoding.UTF8.GetBytes(TransferDropFormat.PayloadAad(dropId, expiresUnix)));

                // E = payload nonce (12) || ciphertext || tag (16), split across parts.
                var e = new byte[12 + ciphertext.Length + 16];
                Buffer.BlockCopy(payloadNonce, 0, e, 0, 12);
                Buffer.BlockCopy(ciphertext, 0, e, 12, ciphertext.Length);
                Buffer.BlockCopy(tag, 0, e, 12 + ciphertext.Length, 16);
                try
                {
                    var count = Math.Max(TransferDropFormat.MinimumParts,
                        (int)Math.Ceiling(e.Length / (double)TransferDropFormat.MaxPartPlaintext));
                    if (count > TransferDropFormat.MaximumParts)
                        throw new InvalidOperationException("Слишком большой объём данных для передачи частями (максимум около 5 МБ).");
                    var pieces = TransferDropFormat.Split(e, count);
                    var shares = new byte[count][];
                    for (var i = 0; i < count - 1; i++) shares[i] = RandomNumberGenerator.GetBytes(32);
                    shares[count - 1] = (byte[])payloadKey.Clone();
                    for (var i = 0; i < count - 1; i++)
                        for (var j = 0; j < 32; j++) shares[count - 1][j] ^= shares[i][j];

                    var keys = new byte[count][];
                    var nonces = new byte[count][];
                    var contents = new string[count];
                    try
                    {
                        for (var i = 0; i < count; i++)
                        {
                            var plain = new byte[32 + pieces[i].Length];
                            Buffer.BlockCopy(shares[i], 0, plain, 0, 32);
                            Buffer.BlockCopy(pieces[i], 0, plain, 32, pieces[i].Length);
                            keys[i] = RandomNumberGenerator.GetBytes(32);
                            nonces[i] = RandomNumberGenerator.GetBytes(12);
                            var partCipher = new byte[plain.Length];
                            var partTag = new byte[16];
                            try
                            {
                                using var aes = new AesGcm(keys[i], 16);
                                aes.Encrypt(nonces[i], plain, partCipher, partTag,
                                    Encoding.UTF8.GetBytes(TransferDropFormat.PartAad(dropId, expiresUnix, i, count)));
                                var sealedBytes = new byte[partCipher.Length + 16];
                                Buffer.BlockCopy(partCipher, 0, sealedBytes, 0, partCipher.Length);
                                Buffer.BlockCopy(partTag, 0, sealedBytes, partCipher.Length, 16);
                                contents[i] = TransferDropFormat.Base64Url(sealedBytes);
                                CryptographicOperations.ZeroMemory(sealedBytes);
                            }
                            finally
                            {
                                CryptographicOperations.ZeroMemory(plain);
                                CryptographicOperations.ZeroMemory(partCipher);
                                CryptographicOperations.ZeroMemory(partTag);
                            }
                        }
                    }
                    catch
                    {
                        foreach (var key in keys) if (key != null) CryptographicOperations.ZeroMemory(key);
                        foreach (var nonce in nonces) if (nonce != null) CryptographicOperations.ZeroMemory(nonce);
                        throw;
                    }
                    finally
                    {
                        foreach (var share in shares) CryptographicOperations.ZeroMemory(share);
                        foreach (var piece in pieces) CryptographicOperations.ZeroMemory(piece);
                    }
                    return new PreparedDrop(dropId, expiresUnix, profile, includePasswords, keys, nonces, contents);
                }
                finally { CryptographicOperations.ZeroMemory(e); }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payloadKey);
                CryptographicOperations.ZeroMemory(payloadNonce);
                CryptographicOperations.ZeroMemory(ciphertext);
                CryptographicOperations.ZeroMemory(tag);
            }
        }
        finally { CryptographicOperations.ZeroMemory(payloadBytes); }
    }

    private sealed record DropPayload(string Format, int Version, long CreatedAt, string Profile, bool IncludesPasswords, DropAccount[] Accounts);
    private sealed record DropAccount(string Name, string Mafile, string? Password);
}

public sealed record DropTicketPart(int Index, string Url, byte[] Nonce, byte[] Key);

public sealed class DropTicket
{
    public required byte[] DropId { get; init; }
    public long ExpiresAtUnix { get; init; }
    public TransferProfile Profile { get; init; }
    public bool IncludesPasswords { get; init; }
    public required IReadOnlyList<DropTicketPart> Parts { get; init; }
    public DateTimeOffset ExpiresAt => DateTimeOffset.FromUnixTimeSeconds(ExpiresAtUnix);
}

public static class TransferDropTicket
{
    public static DropTicket Parse(string code)
    {
        if (string.IsNullOrWhiteSpace(code)) throw new FormatException("Пустой код передачи.");
        var text = code.Trim();
        if (!text.StartsWith(TransferDropFormat.TicketPrefix, StringComparison.Ordinal))
            throw new FormatException("Это не код передачи NebulaAuth Device.");
        var bytes = TransferDropFormat.FromBase64Url(text[TransferDropFormat.TicketPrefix.Length..]);
        if (bytes.Length < 4 + 16 + 8 + 1 + 1) throw new FormatException("Код передачи повреждён.");
        var span = bytes.AsSpan();
        if (!span[..4].SequenceEqual("NBD2"u8)) throw new FormatException("Неподдерживаемая версия кода передачи.");
        var offset = 4;
        var dropId = span.Slice(offset, 16).ToArray();
        offset += 16;
        var expiresAt = BinaryPrimitives.ReadInt64BigEndian(span.Slice(offset, 8));
        offset += 8;
        var count = span[offset++];
        var flags = span[offset++];
        if (count is < TransferDropFormat.MinimumParts or > TransferDropFormat.MaximumParts)
            throw new FormatException("Недопустимое число частей передачи.");
        if ((flags >> 3) != 0) throw new FormatException("Неподдерживаемые флаги передачи.");
        var parts = new List<DropTicketPart>(count);
        for (var i = 0; i < count; i++)
        {
            if (offset + 2 > span.Length) throw new FormatException("Код передачи обрезан.");
            var urlLength = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(offset, 2));
            offset += 2;
            if (offset + urlLength + 12 + 32 > span.Length) throw new FormatException("Код передачи обрезан.");
            var url = Encoding.UTF8.GetString(span.Slice(offset, urlLength));
            offset += urlLength;
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
                throw new FormatException("Некорректный адрес части.");
            if (!TransferDropFormat.IsAllowedPartUrl(uri, out var urlError))
                throw new FormatException(urlError);
            var nonce = span.Slice(offset, 12).ToArray();
            offset += 12;
            var key = span.Slice(offset, 32).ToArray();
            offset += 32;
            parts.Add(new DropTicketPart(i, url, nonce, key));
        }
        if (offset != span.Length) throw new FormatException("В коде передачи лишние данные.");
        var profile = ((flags >> 1) & 3) == 1 ? TransferProfile.Full : TransferProfile.CodesOnly;
        if (((flags >> 1) & 3) > 1) throw new FormatException("Неподдерживаемый профиль передачи.");
        return new DropTicket
        {
            DropId = dropId,
            ExpiresAtUnix = expiresAt,
            Profile = profile,
            IncludesPasswords = (flags & 1) != 0,
            Parts = parts
        };
    }
}

/// <summary>Desktop-side reference implementation of the mobile reconstruction (used by tests and diagnostics).</summary>
public static class TransferDropRestore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    public static IReadOnlyList<TransferSourceAccount> Restore(DropTicket ticket, IReadOnlyDictionary<int, string> contentsBase64Url)
    {
        var count = ticket.Parts.Count;
        if (contentsBase64Url.Count < count) throw new InvalidOperationException("Получены не все части передачи.");
        if (DateTimeOffset.UtcNow > ticket.ExpiresAt.AddSeconds(120))
            throw new InvalidOperationException("Срок действия передачи истёк.");
        var master = new byte[32];
        using var assembled = new MemoryStream();
        try
        {
            foreach (var part in ticket.Parts.OrderBy(p => p.Index))
            {
                if (!contentsBase64Url.TryGetValue(part.Index, out var text))
                    throw new InvalidOperationException("Получены не все части передачи.");
                var sealedBytes = TransferDropFormat.FromBase64Url(text.Trim());
                if (sealedBytes.Length < 32 + 16) throw new InvalidOperationException("Часть передачи повреждена.");
                var cipher = sealedBytes.AsSpan(0, sealedBytes.Length - 16);
                var tag = sealedBytes.AsSpan(sealedBytes.Length - 16);
                var plain = new byte[cipher.Length];
                try
                {
                    using (var aes = new AesGcm(part.Key, 16))
                    {
                        try
                        {
                            aes.Decrypt(part.Nonce, cipher, tag, plain,
                                Encoding.UTF8.GetBytes(TransferDropFormat.PartAad(ticket.DropId, ticket.ExpiresAtUnix, part.Index, count)));
                        }
                        catch (CryptographicException) { throw new InvalidOperationException("Часть передачи повреждена или ключ не подходит."); }
                    }
                    if (plain.Length < 32) throw new InvalidOperationException("Часть передачи повреждена.");
                    for (var j = 0; j < 32; j++) master[j] ^= plain[j];
                    assembled.Write(plain, 32, plain.Length - 32);
                }
                finally { CryptographicOperations.ZeroMemory(plain); }
            }

            var e = assembled.GetBuffer().AsSpan(0, (int)assembled.Length).ToArray();
            try
            {
                if (e.Length < 12 + 16) throw new InvalidOperationException("Передача повреждена.");
                var nonce = e.AsSpan(0, 12);
                var cipher = e.AsSpan(12, e.Length - 12 - 16);
                var tag = e.AsSpan(e.Length - 16);
                var clear = new byte[cipher.Length];
                try
                {
                    using (var aes = new AesGcm(master, 16))
                    {
                        try
                        {
                            aes.Decrypt(nonce, cipher, tag, clear,
                                Encoding.UTF8.GetBytes(TransferDropFormat.PayloadAad(ticket.DropId, ticket.ExpiresAtUnix)));
                        }
                        catch (CryptographicException) { throw new InvalidOperationException("Передача повреждена или собрана из чужих частей."); }
                    }
                    var payload = JsonSerializer.Deserialize<DropPayloadDto>(clear, JsonOptions)
                                  ?? throw new InvalidOperationException("Передача пуста.");
                    if (payload.Format != TransferDropFormat.PayloadFormat || payload.Version != TransferDropFormat.PayloadVersion)
                        throw new InvalidOperationException("Неподдерживаемая версия передачи.");
                    if (payload.Accounts is null || payload.Accounts.Length is 0 or > 1000)
                        throw new InvalidOperationException("В передаче нет аккаунтов.");
                    if ((payload.Profile == "full") != (ticket.Profile == TransferProfile.Full) ||
                        payload.IncludesPasswords != ticket.IncludesPasswords)
                        throw new InvalidOperationException("Флаги передачи не совпадают с содержимым.");
                    return payload.Accounts.Select(a => new TransferSourceAccount(a.Name, a.Mafile, a.Password)).ToArray();
                }
                finally { CryptographicOperations.ZeroMemory(clear); }
            }
            finally { CryptographicOperations.ZeroMemory(e); }
        }
        finally { CryptographicOperations.ZeroMemory(master); }
    }

    private sealed class DropPayloadDto
    {
        [JsonPropertyName("format")] public string Format { get; init; } = string.Empty;
        [JsonPropertyName("version")] public int Version { get; init; }
        [JsonPropertyName("createdAt")] public long CreatedAt { get; init; }
        [JsonPropertyName("profile")] public string Profile { get; init; } = string.Empty;
        [JsonPropertyName("includesPasswords")] public bool IncludesPasswords { get; init; }
        [JsonPropertyName("accounts")] public DropAccountDto[] Accounts { get; init; } = Array.Empty<DropAccountDto>();
    }

    private sealed class DropAccountDto
    {
        [JsonPropertyName("name")] public string Name { get; init; } = string.Empty;
        [JsonPropertyName("mafile")] public string Mafile { get; init; } = string.Empty;
        [JsonPropertyName("password")] public string? Password { get; init; }
    }
}
