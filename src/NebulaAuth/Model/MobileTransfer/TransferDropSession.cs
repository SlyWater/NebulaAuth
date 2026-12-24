using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace NebulaAuth.Model.MobileTransfer;

public sealed record DropProgress(
    DateTimeOffset ExpiresAt,
    TimeSpan Remaining,
    int TotalParts,
    int ConsumedParts,
    int GoneParts,
    bool Completed,
    DateTimeOffset? DownloadedAt,
    bool Expired)
{
    public bool Finished => Completed || Expired;
}

/// <summary>
/// Publishes the prepared parts through a channel and tracks real consumption of every part until all are downloaded
/// (Completed) or the five-minute lifetime ends (Expired, remaining parts are deleted and local data wiped).
/// </summary>
public sealed class TransferDropSession : IAsyncDisposable
{
    private readonly PreparedDrop _drop;
    private readonly IDropChannel _channel;
    private readonly CancellationTokenSource _cts = new();
    private readonly object _gate = new();
    private readonly bool[] _consumed;
    private readonly DateTimeOffset?[] _consumedAt;
    private readonly bool[] _gone;
    private bool _completed;
    private bool _expired;
    private bool _disposed;
    private bool _cleanupDone;
    private DateTimeOffset? _downloadedAt;
    private Task? _loop;

    public PreparedDrop Drop => _drop;
    public string Ticket => _drop.Ticket ?? throw new InvalidOperationException("Передача ещё не подготовлена.");

    public TransferDropSession(PreparedDrop drop, IDropChannel channel)
    {
        _drop = drop;
        _channel = channel;
        _consumed = new bool[drop.PartCount];
        _consumedAt = new DateTimeOffset?[drop.PartCount];
        _gone = new bool[drop.PartCount];
    }

    public DropProgress Progress
    {
        get
        {
            lock (_gate)
            {
                var remaining = _drop.ExpiresAt - DateTimeOffset.UtcNow;
                if (remaining < TimeSpan.Zero) remaining = TimeSpan.Zero;
                return new DropProgress(_drop.ExpiresAt, remaining, _drop.PartCount,
                    _consumed.Count(value => value), _gone.Count(value => value),
                    _completed, _downloadedAt, _expired);
            }
        }
    }

    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var uploads = await _channel.PublishAsync(_drop, cancellationToken);
        _drop.AttachUploads(uploads);
        _loop = Task.Run(() => PollLoopAsync(_cts.Token));
    }

    private async Task PollLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                if (DateTimeOffset.UtcNow >= _drop.ExpiresAt)
                {
                    await ExpireAsync();
                    return;
                }
                var allConsumed = true;
                for (var i = 0; i < _drop.PartCount; i++)
                {
                    bool done, gone;
                    lock (_gate) { done = _consumed[i]; gone = _gone[i]; }
                    if (done) continue;
                    if (gone) { allConsumed = false; continue; }
                    var observation = await _channel.ObserveAsync(i, cancellationToken);
                    if (observation == DropPartObservation.Consumed)
                    {
                        lock (_gate)
                        {
                            if (!_consumed[i])
                            {
                                _consumed[i] = true;
                                _consumedAt[i] = DateTimeOffset.UtcNow;
                            }
                        }
                    }
                    else if (observation == DropPartObservation.Gone)
                    {
                        lock (_gate) _gone[i] = true;
                        if (DateTimeOffset.UtcNow >= _drop.ExpiresAt)
                        {
                            await ExpireAsync();
                            return;
                        }
                    }
                    bool nowDone;
                    lock (_gate) nowDone = _consumed[i];
                    if (!nowDone) allConsumed = false;
                }
                if (allConsumed)
                {
                    lock (_gate)
                    {
                        if (!_expired && !_completed)
                        {
                            _completed = true;
                            _downloadedAt = DateTimeOffset.UtcNow;
                        }
                    }
                    return;
                }
                await Task.Delay(350, cancellationToken);
            }
        }
        catch (OperationCanceledException) { }
    }

    private async Task ExpireAsync()
    {
        lock (_gate)
        {
            if (_completed || _expired) return;
            _expired = true;
        }
        await CleanupRemainingAsync(TimeSpan.FromSeconds(4));
        _channel.Dispose();
    }

    private async Task CleanupRemainingAsync(TimeSpan timeout)
    {
        List<int> remaining;
        lock (_gate)
        {
            if (_cleanupDone) return;
            _cleanupDone = true;
            remaining = Enumerable.Range(0, _drop.PartCount).Where(i => !_consumed[i]).ToList();
        }
        if (remaining.Count == 0) return;
        using var cleanup = new CancellationTokenSource(timeout);
        foreach (var index in remaining)
        {
            try { await _channel.DeleteAsync(index, cleanup.Token); }
            catch (Exception) { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        _cts.Cancel();
        if (_loop != null)
        {
            try { await Task.WhenAny(_loop, Task.Delay(1500)); }
            catch (Exception) { }
        }
        await CleanupRemainingAsync(TimeSpan.FromSeconds(3));
        _channel.Dispose();
        _drop.Dispose();
        _cts.Dispose();
    }
}
