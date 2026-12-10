namespace AspNetAuthSessionRevocation;

/// <summary>
/// A tracked authentication session (one sign-in on one device).
/// </summary>
/// <param name="SessionId">Opaque session identifier carried in the <c>sid</c> claim.</param>
/// <param name="UserId">Identifier of the user that owns the session.</param>
/// <param name="Device">Free-form device description, usually the User-Agent.</param>
/// <param name="IssuedAt">When the session was started.</param>
/// <param name="LastSeen">When the session was last observed on a request.</param>
/// <param name="RevokedAt">When the session was revoked, or <c>null</c> while it is active.</param>
public sealed record SessionInfo(
    string SessionId,
    string UserId,
    string? Device,
    DateTimeOffset IssuedAt,
    DateTimeOffset LastSeen,
    DateTimeOffset? RevokedAt = null)
{
    /// <summary>Gets a value indicating whether the session has been revoked.</summary>
    public bool IsRevoked => RevokedAt is not null;
}
