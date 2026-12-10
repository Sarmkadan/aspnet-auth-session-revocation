using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace AspNetAuthSessionRevocation;

/// <summary>
/// Registration helpers for session revocation.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Adds session revocation: an in-memory store (unless another one is registered), the snapshot refresher,
    /// JWT bearer and cookie authentication hooks and the authorization policies used by the management API.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Optional options callback.</param>
    public static IServiceCollection AddSessionRevocation(this IServiceCollection services, Action<SessionRevocationOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        var optionsBuilder = services.AddOptions<SessionRevocationOptions>();
        if (configure is not null)
        {
            optionsBuilder.Configure(configure);
        }

        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<SessionRevocationOptions>, SessionRevocationOptionsValidator>());
        optionsBuilder.ValidateOnStart();

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<InMemorySessionStore>();
        services.TryAddSingleton<ISessionRegistry>(sp => sp.GetRequiredService<InMemorySessionStore>());
        services.TryAddSingleton<IRevocationStore>(sp => sp.GetRequiredService<InMemorySessionStore>());
        services.TryAddSingleton<RevocationSnapshotProvider>();
        services.TryAddSingleton<SessionRevocationService>();
        services.AddHostedService<SnapshotRefreshService>();
        services.AddHostedService<RevocationHookConflictCheck>();

        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<Microsoft.AspNetCore.Authentication.JwtBearer.JwtBearerOptions>, JwtBearerRevocationSetup>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>, CookieRevocationSetup>());

        services.AddAuthorization();
        services.AddOptions<AuthorizationOptions>()
            .Configure<IOptions<SessionRevocationOptions>>((auth, revocation) =>
            {
                var o = revocation.Value;
                if (auth.GetPolicy(o.UserPolicyName) is null)
                {
                    auth.AddPolicy(o.UserPolicyName, p => p.RequireAuthenticatedUser());
                }

                if (auth.GetPolicy(o.AdminPolicyName) is null)
                {
                    auth.AddPolicy(o.AdminPolicyName, p => p.RequireAuthenticatedUser().RequireRole(o.AdminRole));
                }
            });

        services.AddProblemDetails();
        return services;
    }

    /// <summary>Replaces the session registry and revocation store with <see cref="SqliteSessionStore"/>.</summary>
    /// <param name="services">The service collection.</param>
    /// <param name="connectionString">SQLite connection string.</param>
    public static IServiceCollection AddSqliteSessionStore(this IServiceCollection services, string connectionString)
    {
        ArgumentNullException.ThrowIfNull(services);
        var store = new SqliteSessionStore(connectionString);
        services.RemoveAll<ISessionRegistry>();
        services.RemoveAll<IRevocationStore>();
        services.AddSingleton(store);
        services.AddSingleton<ISessionRegistry>(store);
        services.AddSingleton<IRevocationStore>(store);
        return services;
    }
}
