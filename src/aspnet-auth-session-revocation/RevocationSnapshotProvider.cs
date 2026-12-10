using Microsoft.Extensions.Options;

namespace AspNetAuthSessionRevocation;

/// <summary>
/// Holds the current <see cref="RevocationSnapshot"/> and rebuilds it from the <see cref="IRevocationStore"/>.
/// </summary>
public sealed class RevocationSnapshotProvider : IDisposable
{
    private readonly IRevocationStore _store;
    private readonly TimeProvider _time;
    private readonly SessionRevocationOptions _options;
    private readonly SemaphoreSlim _refreshLock = new(1, 1);
    private volatile RevocationSnapshot _current = RevocationSnapshot.Empty;

    /// <summary>Initializes a new instance of the <see cref="RevocationSnapshotProvider"/> class.</summary>
    /// <param name="store">The store.</param>
    /// <param name="time">The time provider.</param>
    /// <param name="options">The options.</param>
    public RevocationSnapshotProvider(IRevocationStore store, TimeProvider time, IOptions<SessionRevocationOptions> options)
    {
        _store = store;
        _time = time;
        _options = options.Value;
    }

    /// <summary>Gets the current snapshot.</summary>
    public RevocationSnapshot Current => _current;

    /// <summary>Gets a value indicating whether the current snapshot is older than the configured maximum staleness.</summary>
    public bool IsStale => _current == RevocationSnapshot.Empty || _time.GetUtcNow() - _current.CreatedAt > _options.MaxSnapshotStaleness;

    /// <summary>Rebuilds the snapshot from the store.</summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task<RevocationSnapshot> RefreshAsync(CancellationToken cancellationToken = default)
    {
        await _refreshLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var startedAt = _time.GetUtcNow();
            var state = await _store.LoadStateAsync(cancellationToken).ConfigureAwait(false);
            var snapshot = RevocationSnapshot.Build(state, startedAt, _options.SnapshotFalsePositiveRate);
            _current = snapshot;
            return snapshot;
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    /// <inheritdoc />
    public void Dispose() => _refreshLock.Dispose();
}
