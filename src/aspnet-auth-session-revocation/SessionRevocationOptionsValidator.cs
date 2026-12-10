using Microsoft.Extensions.Options;

namespace AspNetAuthSessionRevocation;

/// <summary>
/// Reports every invalid <see cref="SessionRevocationOptions"/> value at once, each message naming the property.
/// </summary>
internal sealed class SessionRevocationOptionsValidator : IValidateOptions<SessionRevocationOptions>
{
    // PeriodicTimer accepts periods up to uint.MaxValue - 1 milliseconds.
    private static readonly TimeSpan MaxRefreshInterval = TimeSpan.FromMilliseconds(4294967294);

    public ValidateOptionsResult Validate(string? name, SessionRevocationOptions options)
    {
        var failures = new List<string>();

        if (string.IsNullOrWhiteSpace(options.SessionIdClaimType))
        {
            failures.Add($"{nameof(options.SessionIdClaimType)} must be a non-empty claim type.");
        }

        if (string.IsNullOrWhiteSpace(options.UserIdClaimType))
        {
            failures.Add($"{nameof(options.UserIdClaimType)} must be a non-empty claim type.");
        }

        if (options.SnapshotRefreshInterval <= TimeSpan.Zero)
        {
            failures.Add($"{nameof(options.SnapshotRefreshInterval)} must be positive.");
        }
        else if (options.SnapshotRefreshInterval > MaxRefreshInterval)
        {
            failures.Add($"{nameof(options.SnapshotRefreshInterval)} must not exceed {MaxRefreshInterval.TotalMilliseconds} ms (the maximum PeriodicTimer period).");
        }

        if (options.MaxSnapshotStaleness < options.SnapshotRefreshInterval)
        {
            failures.Add($"{nameof(options.MaxSnapshotStaleness)} must be at least {nameof(options.SnapshotRefreshInterval)}.");
        }

        if (!(options.SnapshotFalsePositiveRate > 0 && options.SnapshotFalsePositiveRate < 1))
        {
            failures.Add($"{nameof(options.SnapshotFalsePositiveRate)} must be greater than 0 and less than 1.");
        }

        if (options.LastSeenUpdateInterval < TimeSpan.Zero)
        {
            failures.Add($"{nameof(options.LastSeenUpdateInterval)} must not be negative.");
        }

        if (string.IsNullOrWhiteSpace(options.UserPolicyName))
        {
            failures.Add($"{nameof(options.UserPolicyName)} must be a non-empty policy name.");
        }

        if (string.IsNullOrWhiteSpace(options.AdminPolicyName))
        {
            failures.Add($"{nameof(options.AdminPolicyName)} must be a non-empty policy name.");
        }
        else if (string.Equals(options.UserPolicyName, options.AdminPolicyName, StringComparison.OrdinalIgnoreCase))
        {
            failures.Add($"{nameof(options.UserPolicyName)} and {nameof(options.AdminPolicyName)} must differ, otherwise the admin policy is never registered.");
        }

        if (string.IsNullOrWhiteSpace(options.AdminRole))
        {
            failures.Add($"{nameof(options.AdminRole)} must be a non-empty role name.");
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}
