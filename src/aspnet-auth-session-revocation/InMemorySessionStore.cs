namespace AspNetAuthSessionRevocation;

/// <summary>
/// Process-local implementation of <see cref="ISessionRegistry"/> and <see cref="IRevocationStore"/>.
/// Suitable for tests and single-node deployments that accept losing state on restart.
/// </summary>
public sealed class InMemorySessionStore : ISessionRegistry, IRevocationStore
{
    private readonly Lock _gate = new();
    private readonly Dictionary<string, SessionInfo> _sessions = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _revoked = new(StringComparer.Ordinal);
    private readonly Dictionary<string, RevocationEpoch> _epochs = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public Task RegisterAsync(SessionInfo session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        lock (_gate)
        {
            if (_sessions.TryGetValue(session.SessionId, out var existing) &&
                !string.Equals(existing.UserId, session.UserId, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Session id already belongs to another user.");
            }

            _sessions[session.SessionId] = session;
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<SessionInfo?> GetAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            return Task.FromResult(_sessions.TryGetValue(sessionId, out var s) ? WithRevocation(s) : null);
        }
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<SessionInfo>> ListByUserAsync(string userId, bool includeRevoked = false, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            IReadOnlyList<SessionInfo> list = _sessions.Values
                .Where(s => string.Equals(s.UserId, userId, StringComparison.Ordinal))
                .Select(WithRevocation)
                .Where(s => includeRevoked || !s.IsRevoked)
                .OrderByDescending(s => s.IssuedAt)
                .ToList();
            return Task.FromResult(list);
        }
    }

    /// <inheritdoc />
    public Task TouchAsync(string sessionId, DateTimeOffset seenAt, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            if (_sessions.TryGetValue(sessionId, out var s) && seenAt > s.LastSeen)
            {
                _sessions[sessionId] = s with { LastSeen = seenAt };
            }
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<bool> RevokeSessionAsync(string sessionId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(sessionId);
        lock (_gate)
        {
            return Task.FromResult(_revoked.TryAdd(sessionId, revokedAt));
        }
    }

    /// <inheritdoc />
    public Task<bool> IsSessionRevokedAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            return Task.FromResult(_revoked.ContainsKey(sessionId));
        }
    }

    /// <inheritdoc />
    public Task SetEpochAsync(RevocationEpoch epoch, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(epoch);
        lock (_gate)
        {
            if (!_epochs.TryGetValue(epoch.UserId, out var existing) || existing.NotBefore < epoch.NotBefore)
            {
                _epochs[epoch.UserId] = epoch;
            }
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<RevocationEpoch?> GetEpochAsync(string userId, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            return Task.FromResult(_epochs.GetValueOrDefault(userId));
        }
    }

    /// <inheritdoc />
    public Task<RevocationState> LoadStateAsync(CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            return Task.FromResult(new RevocationState(_revoked.Keys.ToArray(), _epochs.Values.ToArray()));
        }
    }

    private SessionInfo WithRevocation(SessionInfo session) =>
        _revoked.TryGetValue(session.SessionId, out var at) ? session with { RevokedAt = at } : session;
}
