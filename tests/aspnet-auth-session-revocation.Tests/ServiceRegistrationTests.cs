using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AspNetAuthSessionRevocation.Tests;

public sealed class ServiceRegistrationTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"revocation-svc-{Guid.NewGuid():N}.db");

    [Fact]
    public void Defaults_resolve_in_memory_store_for_both_interfaces()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSessionRevocation();

        using var provider = services.BuildServiceProvider();

        var store = provider.GetRequiredService<InMemorySessionStore>();
        Assert.Same(store, provider.GetRequiredService<ISessionRegistry>());
        Assert.Same(store, provider.GetRequiredService<IRevocationStore>());
    }

    [Fact]
    public void Calling_AddSessionRevocation_twice_registers_one_hosted_service_and_one_post_configure_per_type()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSessionRevocation();
        services.AddSessionRevocation();

        Assert.Single(services, d => d.ServiceType == typeof(IHostedService) && d.ImplementationType?.Name == nameof(SnapshotRefreshService));
        Assert.Single(services, d => d.ServiceType == typeof(IPostConfigureOptions<JwtBearerOptions>) && d.ImplementationType == typeof(JwtBearerRevocationSetup));
        Assert.Single(services, d => d.ServiceType == typeof(IPostConfigureOptions<CookieAuthenticationOptions>) && d.ImplementationType == typeof(CookieRevocationSetup));
    }

    [Fact]
    public void Custom_registered_store_wins_when_registered_first()
    {
        var custom = new InMemorySessionStore();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<ISessionRegistry>(custom);
        services.AddSingleton<IRevocationStore>(custom);
        services.AddSessionRevocation();

        using var provider = services.BuildServiceProvider();

        Assert.Same(custom, provider.GetRequiredService<ISessionRegistry>());
        Assert.Same(custom, provider.GetRequiredService<IRevocationStore>());
    }

    [Fact]
    public void Sqlite_store_replaces_in_memory_registrations()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSessionRevocation();
        services.AddSqliteSessionStore($"Data Source={_path};Pooling=False");

        using var provider = services.BuildServiceProvider();

        var store = provider.GetRequiredService<SqliteSessionStore>();
        Assert.Same(store, provider.GetRequiredService<ISessionRegistry>());
        Assert.Same(store, provider.GetRequiredService<IRevocationStore>());
    }

    [Fact]
    public void Existing_policy_with_same_name_is_not_overwritten()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthorization(o => o.AddPolicy("SessionRevocation.User", p => p.RequireRole("x")));
        services.AddSessionRevocation();

        using var provider = services.BuildServiceProvider();

        var policy = provider.GetRequiredService<IOptions<AuthorizationOptions>>().Value.GetPolicy("SessionRevocation.User");
        Assert.NotNull(policy);
        var roles = Assert.Single(policy.Requirements.OfType<RolesAuthorizationRequirement>());
        Assert.Equal(["x"], roles.AllowedRoles);
    }

    [Fact]
    public void Default_policies_are_registered()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSessionRevocation();

        using var provider = services.BuildServiceProvider();

        var auth = provider.GetRequiredService<IOptions<AuthorizationOptions>>().Value;

        var user = auth.GetPolicy("SessionRevocation.User");
        Assert.NotNull(user);
        Assert.Contains(user.Requirements, r => r is DenyAnonymousAuthorizationRequirement);
        Assert.Empty(user.Requirements.OfType<RolesAuthorizationRequirement>());

        var admin = auth.GetPolicy("SessionRevocation.Admin");
        Assert.NotNull(admin);
        Assert.Contains(admin.Requirements, r => r is DenyAnonymousAuthorizationRequirement);
        var roles = Assert.Single(admin.Requirements.OfType<RolesAuthorizationRequirement>());
        Assert.Equal(["session-admin"], roles.AllowedRoles);
    }

    [Fact]
    public void Invalid_options_fail_when_options_are_first_resolved()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSessionRevocation(o => o.SnapshotFalsePositiveRate = 2);

        using var provider = services.BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IOptions<SessionRevocationOptions>>().Value);
    }

    public void Dispose()
    {
        if (File.Exists(_path))
        {
            File.Delete(_path);
        }
    }
}
