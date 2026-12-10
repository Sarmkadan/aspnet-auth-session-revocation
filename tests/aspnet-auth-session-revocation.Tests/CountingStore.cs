namespace AspNetAuthSessionRevocation.Tests;

/// <summary>Forwards every call to an inner store and counts full-state loads.</summary>
internal sealed class CountingStore(IRevocationStore inner) : IRevocationStore
{
    public int LoadStateCalls { get; private set; }

    public Task<bool> RevokeSessionAsync(string sessionId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default) =>
        inner.RevokeSessionAsync(sessionId, revokedAt, cancellationToken);

    public Task<bool> IsSessionRevokedAsync(string sessionId, CancellationToken cancellationToken = default) =>
        inner.IsSessionRevokedAsync(sessionId, cancellationToken);

    public Task SetEpochAsync(RevocationEpoch epoch, CancellationToken cancellationToken = default) =>
        inner.SetEpochAsync(epoch, cancellationToken);

    public Task<RevocationEpoch?> GetEpochAsync(string userId, CancellationToken cancellationToken = default) =>
        inner.GetEpochAsync(userId, cancellationToken);

    public Task<RevocationState> LoadStateAsync(CancellationToken cancellationToken = default)
    {
        LoadStateCalls++;
        return inner.LoadStateAsync(cancellationToken);
    }
}
