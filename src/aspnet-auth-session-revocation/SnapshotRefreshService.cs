using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AspNetAuthSessionRevocation;

/// <summary>
/// Periodically rebuilds the revocation snapshot so that request checks never hit the store.
/// </summary>
internal sealed partial class SnapshotRefreshService : BackgroundService
{
    private readonly RevocationSnapshotProvider _provider;
    private readonly TimeProvider _time;
    private readonly SessionRevocationOptions _options;
    private readonly ILogger<SnapshotRefreshService> _logger;

    public SnapshotRefreshService(
        RevocationSnapshotProvider provider,
        TimeProvider time,
        IOptions<SessionRevocationOptions> options,
        ILogger<SnapshotRefreshService> logger)
    {
        _provider = provider;
        _time = time;
        _options = options.Value;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await RefreshOnceAsync(stoppingToken).ConfigureAwait(false);
        using var timer = new PeriodicTimer(_options.SnapshotRefreshInterval, _time);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                await RefreshOnceAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Shutting down.
        }
    }

    private async Task RefreshOnceAsync(CancellationToken cancellationToken)
    {
        try
        {
            var snapshot = await _provider.RefreshAsync(cancellationToken).ConfigureAwait(false);
            LogRefreshed(_logger, snapshot.RevokedSessionCount, snapshot.EpochCount);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogRefreshFailed(_logger, ex);
        }
    }

    [LoggerMessage(EventId = 1001, Level = LogLevel.Debug, Message = "Revocation snapshot refreshed: {Sessions} revoked sessions, {Epochs} epochs")]
    private static partial void LogRefreshed(ILogger logger, int sessions, int epochs);

    [LoggerMessage(EventId = 1002, Level = LogLevel.Warning, Message = "Revocation snapshot refresh failed; checks fall back to the store once the snapshot is stale")]
    private static partial void LogRefreshFailed(ILogger logger, Exception exception);
}
