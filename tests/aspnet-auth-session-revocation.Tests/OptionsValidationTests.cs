using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AspNetAuthSessionRevocation.Tests;

public sealed class OptionsValidationTests
{
    public static TheoryData<string, Action<SessionRevocationOptions>> InvalidOptions => new()
    {
        { nameof(SessionRevocationOptions.SnapshotFalsePositiveRate), o => o.SnapshotFalsePositiveRate = double.NaN },
        { nameof(SessionRevocationOptions.SnapshotFalsePositiveRate), o => o.SnapshotFalsePositiveRate = 0 },
        { nameof(SessionRevocationOptions.SnapshotFalsePositiveRate), o => o.SnapshotFalsePositiveRate = 1 },
        { nameof(SessionRevocationOptions.LastSeenUpdateInterval), o => o.LastSeenUpdateInterval = TimeSpan.FromSeconds(-1) },
        {
            nameof(SessionRevocationOptions.SnapshotRefreshInterval),
            o =>
            {
                o.SnapshotRefreshInterval = TimeSpan.FromDays(60);
                o.MaxSnapshotStaleness = TimeSpan.FromDays(61);
            }
        },
        { nameof(SessionRevocationOptions.UserPolicyName), o => o.UserPolicyName = " " },
        { nameof(SessionRevocationOptions.AdminRole), o => o.AdminRole = "" },
        {
            nameof(SessionRevocationOptions.AdminPolicyName),
            o => o.AdminPolicyName = o.UserPolicyName
        },
        { nameof(SessionRevocationOptions.SessionIdClaimType), o => o.SessionIdClaimType = "  " },
    };

    [Theory]
    [MemberData(nameof(InvalidOptions))]
    public void Invalid_option_is_reported_by_name(string property, Action<SessionRevocationOptions> configure)
    {
        var ex = Assert.Throws<OptionsValidationException>(() => ResolveOptions(configure));

        Assert.Contains(ex.Failures, failure => failure.Contains(property, StringComparison.Ordinal));
    }

    [Fact]
    public void All_failures_are_reported_together()
    {
        var ex = Assert.Throws<OptionsValidationException>(() => ResolveOptions(o =>
        {
            o.SnapshotFalsePositiveRate = double.NaN;
            o.AdminRole = "";
        }));

        Assert.Equal(2, ex.Failures.Count());
    }

    [Fact]
    public void Defaults_are_valid()
    {
        var options = ResolveOptions(_ => { });

        Assert.Equal("sid", options.SessionIdClaimType);
    }

    [Fact]
    public void Zero_last_seen_interval_is_allowed()
    {
        var options = ResolveOptions(o => o.LastSeenUpdateInterval = TimeSpan.Zero);

        Assert.Equal(TimeSpan.Zero, options.LastSeenUpdateInterval);
    }

    [Fact]
    public void Calling_AddSessionRevocation_twice_registers_one_validator()
    {
        var services = new ServiceCollection();

        services.AddSessionRevocation();
        services.AddSessionRevocation();

        Assert.Equal(1, services.Count(d => d.ServiceType == typeof(IValidateOptions<SessionRevocationOptions>)));
    }

    private static SessionRevocationOptions ResolveOptions(Action<SessionRevocationOptions> configure)
    {
        using var provider = new ServiceCollection()
            .AddLogging()
            .AddSessionRevocation(configure)
            .BuildServiceProvider();

        return provider.GetRequiredService<IOptions<SessionRevocationOptions>>().Value;
    }
}
