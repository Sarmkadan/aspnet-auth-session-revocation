namespace AspNetAuthSessionRevocation;

/// <summary>
/// Durable source of truth for revoked sessions and per-user revocation epochs.
/// </summary>
public interface IRevocationStore
{
    /// <summary>Marks a session as revoked.</summary>
    /// <param name="sessionId">The session id. It does not have to be registered.</param>
    /// <param name="revokedAt">Revocation time.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns><c>true</c> when the session was not revoked before.</returns>
    Task<bool> RevokeSessionAsync(string sessionId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default);

    /// <summary>Returns whether a session has been revoked.</summary>
    /// <param name="sessionId">The session id.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    Task<bool> IsSessionRevokedAsync(string sessionId, CancellationToken cancellationToken = default);

    /// <summary>Stores a revocation epoch. An epoch never moves backwards; older values are ignored.</summary>
    /// <param name="epoch">The epoch.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    Task SetEpochAsync(RevocationEpoch epoch, CancellationToken cancellationToken = default);

    /// <summary>Gets the epoch of a user, or <c>null</c> when none was set.</summary>
    /// <param name="userId">The user id.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    Task<RevocationEpoch?> GetEpochAsync(string userId, CancellationToken cancellationToken = default);

    /// <summary>Loads the full revocation state used to build a <see cref="RevocationSnapshot"/>.</summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    Task<RevocationState> LoadStateAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// The complete revocation state at a point in time.
/// </summary>
/// <param name="RevokedSessionIds">All revoked session ids.</param>
/// <param name="Epochs">All per-user epochs.</param>
public sealed record RevocationState(IReadOnlyCollection<string> RevokedSessionIds, IReadOnlyCollection<RevocationEpoch> Epochs);
