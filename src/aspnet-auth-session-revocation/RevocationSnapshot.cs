namespace AspNetAuthSessionRevocation;

/// <summary>
/// An in-memory, read-only view of the revocation state used on the request hot path.
/// Session ids are held in a Bloom filter (a hit must be confirmed against the store);
/// epochs are held exactly.
/// </summary>
public sealed class RevocationSnapshot
{
    private readonly BloomFilter _revokedSessions;
    private readonly Dictionary<string, RevocationEpoch> _epochs;

    private RevocationSnapshot(BloomFilter revokedSessions, Dictionary<string, RevocationEpoch> epochs, int revokedCount, DateTimeOffset createdAt)
    {
        _revokedSessions = revokedSessions;
        _epochs = epochs;
        RevokedSessionCount = revokedCount;
        CreatedAt = createdAt;
    }

    /// <summary>Gets an empty snapshot that is always considered stale.</summary>
    public static RevocationSnapshot Empty { get; } =
        new(new BloomFilter(0, 0.01), new Dictionary<string, RevocationEpoch>(StringComparer.Ordinal), 0, DateTimeOffset.MinValue);

    /// <summary>Gets when the snapshot was built.</summary>
    public DateTimeOffset CreatedAt { get; }

    /// <summary>Gets the number of revoked sessions captured in the snapshot.</summary>
    public int RevokedSessionCount { get; }

    /// <summary>Gets the number of epochs captured in the snapshot.</summary>
    public int EpochCount => _epochs.Count;

    /// <summary>Builds a snapshot from a store state.</summary>
    /// <param name="state">The state.</param>
    /// <param name="createdAt">Build time.</param>
    /// <param name="falsePositiveRate">Target false-positive rate of the session filter.</param>
    public static RevocationSnapshot Build(RevocationState state, DateTimeOffset createdAt, double falsePositiveRate = 0.01)
    {
        ArgumentNullException.ThrowIfNull(state);
        var filter = new BloomFilter(state.RevokedSessionIds.Count, falsePositiveRate);
        foreach (var sid in state.RevokedSessionIds)
        {
            filter.Add(sid);
        }

        var epochs = new Dictionary<string, RevocationEpoch>(StringComparer.Ordinal);
        foreach (var epoch in state.Epochs)
        {
            if (!epochs.TryGetValue(epoch.UserId, out var existing) || existing.NotBefore < epoch.NotBefore)
            {
                epochs[epoch.UserId] = epoch;
            }
        }

        return new RevocationSnapshot(filter, epochs, state.RevokedSessionIds.Count, createdAt);
    }

    /// <summary>Returns <c>false</c> when the session is definitely not revoked (as of <see cref="CreatedAt"/>).</summary>
    /// <param name="sessionId">The session id.</param>
    public bool MightBeRevoked(string sessionId) => _revokedSessions.MightContain(sessionId);

    /// <summary>Gets the epoch of a user, or <c>null</c>.</summary>
    /// <param name="userId">The user id.</param>
    public RevocationEpoch? GetEpoch(string userId) => _epochs.GetValueOrDefault(userId);
}
