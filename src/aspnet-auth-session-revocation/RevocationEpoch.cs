namespace AspNetAuthSessionRevocation;

/// <summary>
/// How a whole-second JWT <c>iat</c> value relates to an epoch.
/// </summary>
internal enum IatVerdict
{
    /// <summary>The credential was issued in a second before the epoch's second, so it is rejected.</summary>
    Reject,

    /// <summary>The credential was issued in a second after the epoch's second, so it is accepted.</summary>
    Accept,

    /// <summary>The credential and the epoch share a second; only a session registered after the epoch can prove it is newer.</summary>
    SameSecond,
}

/// <summary>
/// A per-user "not-before" stamp: any token or cookie issued before <see cref="NotBefore"/> is rejected.
/// </summary>
/// <param name="UserId">The user the epoch applies to.</param>
/// <param name="NotBefore">Credentials issued strictly before this instant are invalid.</param>
public sealed record RevocationEpoch(string UserId, DateTimeOffset NotBefore)
{
    /// <summary>Returns <c>true</c> when a credential issued at <paramref name="issuedAt"/> is rejected by this epoch.</summary>
    /// <param name="issuedAt">Exact issue time of the credential, compared at full precision.</param>
    public bool Rejects(DateTimeOffset issuedAt) => issuedAt < NotBefore;

    /// <summary>
    /// Classifies a JWT <c>iat</c> value. The claim has whole-second precision, so the comparison is made on
    /// the second: a credential in an earlier second is rejected, one in a later second is accepted, and one
    /// in the same second is reported as <see cref="IatVerdict.SameSecond"/>.
    /// </summary>
    /// <param name="iat">The <c>iat</c> value; its sub-second part is ignored.</param>
    internal IatVerdict ClassifyIat(DateTimeOffset iat)
    {
        var issuedSecond = iat.ToUnixTimeSeconds();
        var epochSecond = NotBefore.ToUnixTimeSeconds();
        return issuedSecond < epochSecond ? IatVerdict.Reject
            : issuedSecond > epochSecond ? IatVerdict.Accept
            : IatVerdict.SameSecond;
    }

    /// <summary>Creates an epoch that takes effect at <paramref name="now"/>, keeping its full precision and normalising the offset to UTC.</summary>
    /// <param name="userId">The user.</param>
    /// <param name="now">The current time.</param>
    /// <exception cref="ArgumentException"><paramref name="userId"/> is null or empty.</exception>
    public static RevocationEpoch At(string userId, DateTimeOffset now)
    {
        ArgumentException.ThrowIfNullOrEmpty(userId);
        return new RevocationEpoch(userId, now.ToUniversalTime());
    }
}
