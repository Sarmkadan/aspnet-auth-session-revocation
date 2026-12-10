using System.Security.Claims;

namespace AspNetAuthSessionRevocation;

/// <summary>
/// Options for session revocation.
/// </summary>
public sealed class SessionRevocationOptions
{
    /// <summary>Gets or sets the claim type that carries the session id. Default <c>sid</c>.</summary>
    public string SessionIdClaimType { get; set; } = "sid";

    /// <summary>Gets or sets the claim type that carries the user id. <c>sub</c> is used as a fallback.</summary>
    public string UserIdClaimType { get; set; } = ClaimTypes.NameIdentifier;

    /// <summary>Gets or sets how often the hosted service rebuilds the snapshot. Default 5 seconds.</summary>
    public TimeSpan SnapshotRefreshInterval { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Gets or sets the maximum snapshot age. When the snapshot is older (for example because refreshes
    /// fail), checks fall back to the store. Default 30 seconds.
    /// </summary>
    public TimeSpan MaxSnapshotStaleness { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Gets or sets the false-positive rate of the snapshot filter. Default 0.01.</summary>
    public double SnapshotFalsePositiveRate { get; set; } = 0.01;

    /// <summary>Gets or sets whether principals without a session id claim are rejected. Default <c>false</c>.</summary>
    public bool RequireSessionId { get; set; }

    /// <summary>Gets or sets the minimum interval between last-seen writes for one session. Default 1 minute.</summary>
    public TimeSpan LastSeenUpdateInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>Gets or sets the name of the policy guarding the self-service endpoints.</summary>
    public string UserPolicyName { get; set; } = "SessionRevocation.User";

    /// <summary>Gets or sets the name of the policy guarding the revoke-by-user endpoint.</summary>
    public string AdminPolicyName { get; set; } = "SessionRevocation.Admin";

    /// <summary>Gets or sets the role required by the default admin policy.</summary>
    public string AdminRole { get; set; } = "session-admin";

    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(SessionIdClaimType) || string.IsNullOrWhiteSpace(UserIdClaimType))
        {
            throw new InvalidOperationException("Session and user id claim types must be set.");
        }

        if (SnapshotRefreshInterval <= TimeSpan.Zero)
        {
            throw new InvalidOperationException("SnapshotRefreshInterval must be positive.");
        }

        if (MaxSnapshotStaleness < SnapshotRefreshInterval)
        {
            throw new InvalidOperationException("MaxSnapshotStaleness must be at least SnapshotRefreshInterval.");
        }

        if (SnapshotFalsePositiveRate is <= 0 or >= 1)
        {
            throw new InvalidOperationException("SnapshotFalsePositiveRate must be between 0 and 1.");
        }
    }
}
