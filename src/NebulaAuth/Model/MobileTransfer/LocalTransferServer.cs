using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NebulaAuth.Model.MobileTransfer;

/// <summary>Five-minute, single-download LAN server. Only ciphertext is sent over HTTP; the key stays in the QR code.</summary>
public sealed class LocalTransferServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stop = new(TimeSpan.FromMinutes(5));
    private readonly byte[] _archive;
    private readonly string _path = "/" + TransferArchive.Base64Url(RandomNumberGenerator.GetBytes(24));
    public string DownloadUrl { get; }
    public Task Completion { get; }
    public bool WasDownloaded { get; private set; }
    public static IPAddress[] LocalAddresses() => NetworkInterface.GetAllNetworkInterfaces()
        .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
        .SelectMany(n => n.GetIPProperties().UnicastAddresses).Select(a => a.Address)
        .Where(IsPrivate).Distinct().ToArray();
    public static bool IsPrivate(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork) return false;
        var b=address.GetAddressBytes();
        return b[0] == 10 || b[0] == 192 && b[1] == 168 || b[0] == 172 && b[1] is >=16 and <=31 || b[0] == 169 && b[1] == 254;
    }
    public LocalTransferServer(IPAddress address, byte[] archive)
    {
        if (!IsPrivate(address)) throw new ArgumentException("Choose a private LAN address.");
        _archive=archive;
        _listener=new TcpListener(address,0); _listener.Start(4);
        DownloadUrl=$"http://{address}:{((IPEndPoint)_listener.LocalEndpoint).Port}{_path}";
        Completion=ServeAsync();
    }
    private async Task ServeAsync()
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                using var client=await _listener.AcceptTcpClientAsync(_stop.Token);
                using var timeout=CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                timeout.CancelAfter(TimeSpan.FromSeconds(10));
                try
                {
                    await using var stream=client.GetStream();
                    using var header=new MemoryStream();
                    var buffer=new byte[1];
                    while (header.Length < 8192)
                    {
                        if (await stream.ReadAsync(buffer,timeout.Token) == 0) break;
                        header.WriteByte(buffer[0]);
                        if (header.Length >= 4 && Encoding.ASCII.GetString(header.GetBuffer(),(int)header.Length-4,4) == "\r\n\r\n") break;
                    }
                    var request=Encoding.ASCII.GetString(header.ToArray()).Split("\r\n")[0];
                    if (request != $"GET {_path} HTTP/1.1" && request != $"GET {_path} HTTP/1.0")
                    {
                        await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),timeout.Token);
                        continue;
                    }
                    var response=Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: {_archive.Length}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(response,timeout.Token);
                    await stream.WriteAsync(_archive,timeout.Token);
                    await stream.FlushAsync(timeout.Token);
                    WasDownloaded=true;
                    return;
                }
                catch (Exception ex) when (ex is IOException or OperationCanceledException or SocketException) { }
            }
        }
        catch (OperationCanceledException) { }
        catch (SocketException) when (_stop.IsCancellationRequested) { }
        finally { _listener.Stop(); }
    }
    public void Dispose() { _stop.Cancel(); _listener.Stop(); }
}
