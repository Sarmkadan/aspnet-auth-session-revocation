namespace AspNetAuthSessionRevocation;

/// <summary>
/// A per-user "not-before" stamp: any token or cookie issued before <see cref="NotBefore"/> is rejected.
/// </summary>
/// <param name="UserId">The user the epoch applies to.</param>
/// <param name="NotBefore">Credentials issued strictly before this instant are invalid.</param>
public sealed record RevocationEpoch(string UserId, DateTimeOffset NotBefore)
{
    /// <summary>Returns <c>true</c> when a credential issued at <paramref name="issuedAt"/> is rejected by this epoch.</summary>
    /// <param name="issuedAt">Issue time of the credential.</param>
    public bool Rejects(DateTimeOffset issuedAt) => issuedAt < NotBefore;

    /// <summary>
    /// Creates an epoch for <paramref name="now"/> truncated to whole seconds, matching the
    /// granularity of the JWT <c>iat</c> claim so that a fresh sign-in in the same second stays valid.
    /// </summary>
    /// <param name="userId">The user.</param>
    /// <param name="now">The current time.</param>
    public static RevocationEpoch At(string userId, DateTimeOffset now)
    {
        ArgumentException.ThrowIfNullOrEmpty(userId);
        var truncated = DateTimeOffset.FromUnixTimeSeconds(now.ToUnixTimeSeconds());
        return new RevocationEpoch(userId, truncated);
    }
}
