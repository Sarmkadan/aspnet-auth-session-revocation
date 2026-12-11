namespace AspNetAuthSessionRevocation.Tests;

/// <summary>
/// Forwards every call to an inner store. While <see cref="FailLoadState"/> or <see cref="FailIsSessionRevoked"/>
/// is set, the matching call throws like an unreachable database would. Calls are counted, failed or not.
/// </summary>
internal sealed class FlakyRevocationStore(IRevocationStore inner) : IRevocationStore
{
    private volatile bool _failLoadState;
    private volatile bool _failIsSessionRevoked;
    private int _loadStateCalls;
    private int _isSessionRevokedCalls;

    public bool FailLoadState
    {
        get => _failLoadState;
        set => _failLoadState = value;
    }

    public bool FailIsSessionRevoked
    {
        get => _failIsSessionRevoked;
        set => _failIsSessionRevoked = value;
    }

    public int LoadStateCalls => Volatile.Read(ref _loadStateCalls);

    public int IsSessionRevokedCalls => Volatile.Read(ref _isSessionRevokedCalls);

    public Task<bool> RevokeSessionAsync(string sessionId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default) =>
        inner.RevokeSessionAsync(sessionId, revokedAt, cancellationToken);

    public async Task<bool> IsSessionRevokedAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _isSessionRevokedCalls);
        if (FailIsSessionRevoked)
        {
            throw new InvalidOperationException("Revocation store is unavailable.");
        }

        return await inner.IsSessionRevokedAsync(sessionId, cancellationToken).ConfigureAwait(false);
    }

    public Task SetEpochAsync(RevocationEpoch epoch, CancellationToken cancellationToken = default) =>
        inner.SetEpochAsync(epoch, cancellationToken);

    public Task<RevocationEpoch?> GetEpochAsync(string userId, CancellationToken cancellationToken = default) =>
        inner.GetEpochAsync(userId, cancellationToken);

    public async Task<RevocationState> LoadStateAsync(CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _loadStateCalls);
        if (FailLoadState)
        {
            throw new InvalidOperationException("Revocation store is unavailable.");
        }

        return await inner.LoadStateAsync(cancellationToken).ConfigureAwait(false);
    }
}
