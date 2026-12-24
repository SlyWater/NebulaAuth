using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace NebulaAuth.Model.MobileTransfer;

public enum DropPartObservation
{
    Skipped,
    Alive,
    Consumed,
    Gone,
    RateLimited
}

/// <summary>A place that can host encrypted parts. Any open HTTP host can be plugged in; VoidPaste is the built-in one.</summary>
public interface IDropChannel : IDisposable
{
    Task<IReadOnlyList<DropPartUpload>> PublishAsync(PreparedDrop drop, CancellationToken cancellationToken);
    Task<DropPartObservation> ObserveAsync(int index, CancellationToken cancellationToken);
    Task DeleteAsync(int index, CancellationToken cancellationToken);
}

/// <summary>
/// Open internet host (VoidPaste): anonymous encrypted pastes, one per part, burn-after-reading and a 5-minute server-side expiry.
/// The management token stays on the PC and is used only to delete leftover parts when the QR expires or the user cancels.
/// </summary>
public sealed class VoidPasteDropChannel : IDropChannel
{
    public const string DefaultBaseUrl = "https://voidpaste.com";
    public const string ProviderName = "VoidPaste";
    private static readonly TimeSpan QuickPoll = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan MediumPoll = TimeSpan.FromSeconds(6);
    private static readonly TimeSpan SlowPoll = TimeSpan.FromSeconds(20);

    private readonly Uri _baseAddress;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly Dictionary<int, string> _ids = new();
    private readonly Dictionary<int, string?> _tokens = new();
    private readonly Dictionary<int, DateTimeOffset> _publishedAt = new();
    private readonly Dictionary<int, DateTimeOffset> _nextPoll = new();
    private readonly Dictionary<int, TimeSpan> _backoff = new();
    private bool _disposed;

    public VoidPasteDropChannel(Uri? baseAddress = null, HttpClient? httpClient = null)
    {
        var normalized = (baseAddress ?? new Uri(DefaultBaseUrl)).AbsoluteUri.TrimEnd('/') + "/";
        _baseAddress = new Uri(normalized);
        if (httpClient != null)
        {
            _http = httpClient;
            _ownsHttp = false;
        }
        else
        {
            _http = new HttpClient(new SocketsHttpHandler
            {
                UseProxy = false,
                ConnectTimeout = TimeSpan.FromSeconds(12),
                AutomaticDecompression = DecompressionMethods.All
            })
            {
                Timeout = TimeSpan.FromSeconds(25)
            };
            _http.DefaultRequestHeaders.UserAgent.ParseAdd("NebulaAuthDevice/2.0.1");
            _ownsHttp = true;
        }
    }

    public async Task<IReadOnlyList<DropPartUpload>> PublishAsync(PreparedDrop drop, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var uploads = new List<DropPartUpload>(drop.PartCount);
        // The service accepts relative durations; "5m" matches the QR lifetime exactly.
        const string expiration = "5m";
        for (var i = 0; i < drop.PartCount; i++)
        {
            var payload = JsonSerializer.Serialize(new VoidPasteCreate(
                drop.PartContent(i), "unlisted", expiration, true, true, true,
                new VoidPasteEncryptionMeta(1, "AES-256-GCM", TransferDropFormat.Base64Url(drop.PartNonce(i)))));
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_baseAddress, "api/v1/pastes"))
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json")
            };
            request.Headers.TryAddWithoutValidation("X-VoidPaste-Anonymous", "true");
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseContentRead, cancellationToken);
            var body = await response.Content.ReadAsStringAsync(cancellationToken);
            if (!response.IsSuccessStatusCode)
                throw new InvalidOperationException(DescribeError((int)response.StatusCode, body));
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            if (!root.TryGetProperty("paste", out var paste) ||
                !paste.TryGetProperty("id", out var idElement) ||
                !paste.TryGetProperty("raw_url", out var rawUrlElement))
                throw new InvalidOperationException("Открытый хост вернул неожиданный ответ.");
            var id = idElement.GetString() ?? throw new InvalidOperationException("Открытый хост не вернул идентификатор части.");
            var rawUrl = rawUrlElement.GetString() ?? throw new InvalidOperationException("Открытый хост не вернул адрес части.");
            var absolute = new Uri(_baseAddress, rawUrl).AbsoluteUri;
            string? token = null;
            if (root.TryGetProperty("management_token", out var tokenElement) && tokenElement.ValueKind == JsonValueKind.String)
                token = tokenElement.GetString();
            var now = DateTimeOffset.UtcNow;
            _ids[i] = id;
            _tokens[i] = token;
            _publishedAt[i] = now;
            _nextPoll[i] = now + QuickPoll;
            _backoff[i] = TimeSpan.Zero;
            uploads.Add(new DropPartUpload(i, absolute, token));
        }
        return uploads;
    }

    public async Task<DropPartObservation> ObserveAsync(int index, CancellationToken cancellationToken)
    {
        if (_disposed || !_ids.TryGetValue(index, out var id)) return DropPartObservation.Gone;
        var now = DateTimeOffset.UtcNow;
        if (now < _nextPoll[index]) return DropPartObservation.Skipped;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_baseAddress, $"api/v1/pastes/{id}/meta"));
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            var code = (int)response.StatusCode;
            if (code == 200)
            {
                ScheduleNext(index, now, success: true);
                return DropPartObservation.Alive;
            }
            if (code == 410) return DropPartObservation.Consumed;
            if (code == 404) return DropPartObservation.Gone;
            if (code == 429)
            {
                // Anonymous reads are rate limited per IP; back off and keep the last known state.
                var previous = _backoff[index] > TimeSpan.Zero ? _backoff[index] : CurrentInterval(now - _publishedAt[index]);
                var next = TimeSpan.FromSeconds(Math.Min(60, Math.Max(4, previous.TotalSeconds * 2)));
                _backoff[index] = next;
                _nextPoll[index] = now + next;
                return DropPartObservation.RateLimited;
            }
            ScheduleNext(index, now, success: true);
            return DropPartObservation.Alive;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception)
        {
            _nextPoll[index] = now + TimeSpan.FromSeconds(3);
            return DropPartObservation.Skipped;
        }
    }

    public async Task DeleteAsync(int index, CancellationToken cancellationToken)
    {
        if (_disposed || !_ids.TryGetValue(index, out var id)) return;
        using var request = new HttpRequestMessage(HttpMethod.Delete, new Uri(_baseAddress, $"api/v1/pastes/{id}"));
        if (_tokens.TryGetValue(index, out var token) && !string.IsNullOrEmpty(token))
            request.Headers.TryAddWithoutValidation("X-Paste-Management-Token", token);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
    }

    private void ScheduleNext(int index, DateTimeOffset now, bool success)
    {
        var interval = CurrentInterval(now - _publishedAt[index]);
        if (success && _backoff[index] > interval) interval = _backoff[index];
        _nextPoll[index] = now + interval;
    }

    private TimeSpan CurrentInterval(TimeSpan elapsed)
    {
        if (elapsed < TimeSpan.FromSeconds(10)) return QuickPoll;
        if (elapsed < TimeSpan.FromSeconds(60)) return MediumPoll;
        return SlowPoll;
    }

    private static string DescribeError(int status, string body)
    {
        string? code = null;
        try
        {
            using var document = JsonDocument.Parse(body);
            if (document.RootElement.TryGetProperty("error", out var error) && error.TryGetProperty("code", out var codeElement))
                code = codeElement.GetString();
        }
        catch (JsonException) { }
        return status switch
        {
            429 => "Открытый хост временно ограничил частоту загрузок (не более 30 частей в час). Повторите позже или выберите локальную сеть.",
            413 => "Часть передачи слишком большая для открытого хоста.",
            422 => "Открытый хост отклонил содержимое части" + (string.IsNullOrEmpty(code) ? "." : $" ({code})."),
            503 => "Открытый хост временно недоступен. Повторите позже или выберите локальную сеть.",
            _ => $"Открытый хост вернул ошибку HTTP {status}" + (string.IsNullOrEmpty(code) ? "." : $" ({code}).")
        };
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _ids.Clear();
        _tokens.Clear();
        if (_ownsHttp) _http.Dispose();
    }

    private sealed record VoidPasteCreate(
        [property: JsonPropertyName("content")] string Content,
        [property: JsonPropertyName("visibility")] string Visibility,
        [property: JsonPropertyName("expiration")] string Expiration,
        [property: JsonPropertyName("burn_after_reading")] bool BurnAfterReading,
        [property: JsonPropertyName("no_index")] bool NoIndex,
        [property: JsonPropertyName("client_encrypted")] bool ClientEncrypted,
        [property: JsonPropertyName("encryption_meta")] VoidPasteEncryptionMeta EncryptionMeta);

    private sealed record VoidPasteEncryptionMeta(
        [property: JsonPropertyName("v")] int V,
        [property: JsonPropertyName("alg")] string Alg,
        [property: JsonPropertyName("iv")] string Iv);
}

/// <summary>Local Wi-Fi channel: each part has its own unguessable path and is served exactly once, then wiped from memory.</summary>
public sealed class LocalNetworkDropChannel : IDropChannel
{
    private readonly IPAddress _address;
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stop = new();
    private readonly object _gate = new();
    private readonly List<byte[]?> _contents = new();
    private readonly List<bool> _consumed = new();
    private readonly List<string> _paths = new();
    private readonly Task _serve;
    private bool _started;
    private bool _disposed;

    public LocalNetworkDropChannel(IPAddress address)
    {
        if (!TransferDropFormat.IsPrivate(address)) throw new ArgumentException("Выберите частный адрес локальной сети.");
        _address = address;
        _listener = new TcpListener(address, 0);
        _serve = Task.CompletedTask;
    }

    public static IPAddress[] LocalAddresses() => NetworkInterface.GetAllNetworkInterfaces()
        .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
        .SelectMany(n => n.GetIPProperties().UnicastAddresses).Select(a => a.Address)
        .Where(TransferDropFormat.IsPrivate).Distinct().ToArray();

    public Task<IReadOnlyList<DropPartUpload>> PublishAsync(PreparedDrop drop, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_started) throw new InvalidOperationException("Локальный сервер уже запущен.");
        _started = true;
        _listener.Start(8);
        var port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        var uploads = new List<DropPartUpload>(drop.PartCount);
        lock (_gate)
        {
            for (var i = 0; i < drop.PartCount; i++)
            {
                var path = "/" + TransferDropFormat.Base64Url(RandomNumberGenerator.GetBytes(24));
                _contents.Add(Encoding.ASCII.GetBytes(drop.PartContent(i)));
                _consumed.Add(false);
                _paths.Add(path);
                uploads.Add(new DropPartUpload(i, $"http://{_address}:{port}{path}", null));
            }
        }
        var remaining = drop.ExpiresAt - DateTimeOffset.UtcNow;
        if (remaining <= TimeSpan.Zero) _stop.Cancel();
        else _stop.CancelAfter(remaining);
        _ = ServeAsync();
        return Task.FromResult<IReadOnlyList<DropPartUpload>>(uploads);
    }

    public Task<DropPartObservation> ObserveAsync(int index, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (index < 0 || index >= _consumed.Count) return Task.FromResult(DropPartObservation.Gone);
            return Task.FromResult(_consumed[index] ? DropPartObservation.Consumed : DropPartObservation.Alive);
        }
    }

    public Task DeleteAsync(int index, CancellationToken cancellationToken) => Task.CompletedTask;

    private async Task ServeAsync()
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                _ = HandleAsync(client);
            }
        }
        catch (OperationCanceledException) { }
        catch (SocketException) when (_stop.IsCancellationRequested) { }
        catch (ObjectDisposedException) { }
    }

    private async Task HandleAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                timeout.CancelAfter(TimeSpan.FromSeconds(8));
                await using var stream = client.GetStream();
                using var header = new MemoryStream();
                var buffer = new byte[512];
                while (header.Length < 8192)
                {
                    var read = await stream.ReadAsync(buffer, timeout.Token);
                    if (read <= 0) break;
                    header.Write(buffer, 0, read);
                    var data = header.GetBuffer();
                    var length = (int)header.Length;
                    if (length >= 4 && data[length - 4] == '\r' && data[length - 3] == '\n' && data[length - 2] == '\r' && data[length - 1] == '\n') break;
                }
                var request = Encoding.ASCII.GetString(header.GetBuffer(), 0, (int)header.Length);
                var firstLine = request.Split("\r\n", 2)[0].Split(' ');
                if (firstLine.Length < 2) { await WriteStatusAsync(stream, 400, "Bad Request", timeout.Token); return; }
                var method = firstLine[0];
                var path = firstLine[1];
                if (method is not ("GET" or "HEAD")) { await WriteStatusAsync(stream, 405, "Method Not Allowed", timeout.Token); return; }
                int index;
                lock (_gate) index = _paths.IndexOf(path);
                if (index < 0) { await WriteStatusAsync(stream, 404, "Not Found", timeout.Token); return; }
                byte[]? content;
                lock (_gate) content = _consumed[index] ? null : _contents[index];
                if (content == null) { await WriteStatusAsync(stream, 410, "Gone", timeout.Token); return; }
                var responseHeader = Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {content.Length}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(responseHeader, timeout.Token);
                if (method == "GET") await stream.WriteAsync(content, timeout.Token);
                await stream.FlushAsync(timeout.Token);
                if (method == "GET")
                {
                    lock (_gate)
                    {
                        if (!_consumed[index])
                        {
                            _consumed[index] = true;
                            _contents[index] = null;
                            CryptographicOperations.ZeroMemory(content);
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException) { }
        }
    }

    private static async Task WriteStatusAsync(NetworkStream stream, int status, string reason, CancellationToken cancellationToken)
    {
        var bytes = Encoding.ASCII.GetBytes($"HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        await stream.WriteAsync(bytes, cancellationToken);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { _stop.Cancel(); } catch (ObjectDisposedException) { }
        try { _listener.Stop(); } catch (SocketException) { }
        lock (_gate)
        {
            for (var i = 0; i < _contents.Count; i++)
            {
                if (_contents[i] is { } data) CryptographicOperations.ZeroMemory(data);
                _contents[i] = null;
            }
        }
        _stop.Dispose();
    }
}
