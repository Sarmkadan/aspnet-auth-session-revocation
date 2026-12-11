namespace AspNetAuthSessionRevocation;

/// <summary>
/// Keeps track of issued sessions so that users can see and manage them.
/// </summary>
public interface ISessionRegistry
{
    /// <summary>Registers a newly started session. Re-registering an existing id for the same user updates it; for a different user it throws <see cref="InvalidOperationException"/> and leaves the owner unchanged.</summary>
    /// <param name="session">The session.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    Task RegisterAsync(SessionInfo session, CancellationToken cancellationToken = default);

    /// <summary>Gets a session by id, or <c>null</c> when it is unknown.</summary>
    /// <param name="sessionId">The session id.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    Task<SessionInfo?> GetAsync(string sessionId, CancellationToken cancellationToken = default);

    /// <summary>Lists the sessions of a user, newest first.</summary>
    /// <param name="userId">The user id.</param>
    /// <param name="includeRevoked">Whether revoked sessions are included.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    Task<IReadOnlyList<SessionInfo>> ListByUserAsync(string userId, bool includeRevoked = false, CancellationToken cancellationToken = default);

    /// <summary>Updates the last-seen time of a session. Unknown sessions are ignored.</summary>
    /// <param name="sessionId">The session id.</param>
    /// <param name="seenAt">The observation time.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    Task TouchAsync(string sessionId, DateTimeOffset seenAt, CancellationToken cancellationToken = default);
}
