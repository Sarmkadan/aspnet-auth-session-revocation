using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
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
        services.Replace(ServiceDescriptor.Singleton<IAuthorizationMiddlewareResultHandler>(
            sp => new SessionManagementCacheControlHandler(new AuthorizationMiddlewareResultHandler())));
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
    /// <exception cref="ArgumentException"><paramref name="connectionString"/> is null, empty or white space.</exception>
    public static IServiceCollection AddSqliteSessionStore(this IServiceCollection services, string connectionString)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);
        return services.AddSqliteSessionStore(_ => connectionString);
    }

    /// <summary>
    /// Replaces the session registry and revocation store with a single <see cref="SqliteSessionStore"/> created by the container.
    /// The factory runs once, when the store is first resolved, so the connection string may come from registered services.
    /// The store is a container singleton and is disposed when the service provider is disposed.
    /// A later call replaces an earlier registration of the store instead of adding a second one.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="connectionStringFactory">Returns the SQLite connection string. Called at most once; the value is not validated here.</param>
    public static IServiceCollection AddSqliteSessionStore(this IServiceCollection services, Func<IServiceProvider, string> connectionStringFactory)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(connectionStringFactory);
        services.RemoveAll<SqliteSessionStore>();
        services.RemoveAll<ISessionRegistry>();
        services.RemoveAll<IRevocationStore>();
        services.AddSingleton(sp => new SqliteSessionStore(connectionStringFactory(sp)));
        services.AddSingleton<ISessionRegistry>(sp => sp.GetRequiredService<SqliteSessionStore>());
        services.AddSingleton<IRevocationStore>(sp => sp.GetRequiredService<SqliteSessionStore>());
        return services;
    }
}
