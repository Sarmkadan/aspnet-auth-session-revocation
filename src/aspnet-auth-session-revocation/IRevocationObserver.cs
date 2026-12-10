namespace AspNetAuthSessionRevocation;

/// <summary>
/// Kind of revocation that happened.
/// </summary>
public enum RevocationKind
{
    /// <summary>A single session was revoked.</summary>
    Session,

    /// <summary>All sessions of a user except the current one were revoked.</summary>
    AllExceptCurrent,

    /// <summary>All sessions of a user were revoked and a new epoch was stamped.</summary>
    User,
}

/// <summary>
/// Audit record describing a revocation.
/// </summary>
/// <param name="Kind">The kind of revocation.</param>
/// <param name="UserId">The affected user, when known.</param>
/// <param name="SessionIds">The sessions that were revoked by this action.</param>
/// <param name="Actor">Who performed the revocation (user id, "system", ...), when known.</param>
/// <param name="Reason">Free-form reason, for example "password-change".</param>
/// <param name="OccurredAt">When the revocation happened.</param>
public sealed record RevocationEvent(
    RevocationKind Kind,
    string? UserId,
    IReadOnlyList<string> SessionIds,
    string? Actor,
    string? Reason,
    DateTimeOffset OccurredAt);

/// <summary>
/// Receives an audit event for every revocation. Exceptions thrown by observers are logged and swallowed.
/// </summary>
public interface IRevocationObserver
{
    /// <summary>Called after a revocation has been persisted.</summary>
    /// <param name="revocation">The audit event.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    Task OnRevokedAsync(RevocationEvent revocation, CancellationToken cancellationToken = default);
}
