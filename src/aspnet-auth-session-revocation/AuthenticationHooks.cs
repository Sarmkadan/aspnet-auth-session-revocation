using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;

namespace AspNetAuthSessionRevocation;

/// <summary>
/// Chains a revocation check onto <see cref="JwtBearerEvents.OnTokenValidated"/> for every JWT bearer scheme.
/// </summary>
internal sealed class JwtBearerRevocationSetup : IPostConfigureOptions<JwtBearerOptions>
{
    /// <exception cref="InvalidOperationException">
    /// <c>JwtBearerOptions.EventsType</c> is set. The handler then ignores <see cref="JwtBearerOptions.Events"/>,
    /// so the revocation check would never run.
    /// </exception>
    public void PostConfigure(string? name, JwtBearerOptions options)
    {
        if (options.EventsType is not null)
        {
            throw new InvalidOperationException(
                "JwtBearerOptions.EventsType is not supported together with session revocation: the JWT bearer handler ignores " +
                "JwtBearerOptions.Events in that case, so the revocation check would be skipped. Assign the custom events " +
                "to JwtBearerOptions.Events instead.");
        }

        options.Events ??= new JwtBearerEvents();
        var inner = options.Events.OnTokenValidated;
        options.Events.OnTokenValidated = async context =>
        {
            await inner(context).ConfigureAwait(false);
            if (context.Result is not null || context.Principal is null)
            {
                return;
            }

            DateTimeOffset? issuedAt = context.SecurityToken is JsonWebToken jwt && jwt.IssuedAt != DateTime.MinValue
                ? new DateTimeOffset(DateTime.SpecifyKind(jwt.IssuedAt, DateTimeKind.Utc))
                : null;
            var service = context.HttpContext.RequestServices.GetRequiredService<SessionRevocationService>();
            var result = await service.CheckJwtAsync(context.Principal, issuedAt, context.HttpContext.RequestAborted).ConfigureAwait(false);
            if (result != SessionCheckResult.Valid)
            {
                context.Fail($"Session rejected: {result}.");
            }
        };
    }
}

/// <summary>
/// Chains a revocation check onto <see cref="CookieAuthenticationEvents.ValidatePrincipal"/> and stamps a
/// <c>sid</c> claim in <see cref="CookieAuthenticationEvents.OnSigningIn"/> for every cookie scheme.
/// </summary>
internal sealed class CookieRevocationSetup : IPostConfigureOptions<CookieAuthenticationOptions>
{
    /// <exception cref="InvalidOperationException">
    /// <c>CookieAuthenticationOptions.EventsType</c> is set. The handler then ignores
    /// <see cref="CookieAuthenticationOptions.Events"/>, so the revocation check would never run.
    /// </exception>
    public void PostConfigure(string? name, CookieAuthenticationOptions options)
    {
        if (options.EventsType is not null)
        {
            throw new InvalidOperationException(
                "CookieAuthenticationOptions.EventsType is not supported together with session revocation: the cookie handler " +
                "ignores CookieAuthenticationOptions.Events in that case, so the revocation check would be skipped. Assign the " +
                "custom events to CookieAuthenticationOptions.Events instead.");
        }

        var events = options.Events;
        var innerValidate = events.OnValidatePrincipal;
        events.OnValidatePrincipal = async context =>
        {
            await innerValidate(context).ConfigureAwait(false);
            if (context.Principal is null)
            {
                return;
            }

            var service = context.HttpContext.RequestServices.GetRequiredService<SessionRevocationService>();
            var result = await service.CheckAsync(context.Principal, context.Properties.IssuedUtc, context.HttpContext.RequestAborted).ConfigureAwait(false);
            if (result != SessionCheckResult.Valid)
            {
                context.RejectPrincipal();
                await context.HttpContext.SignOutAsync(context.Scheme.Name).ConfigureAwait(false);
            }
        };

        var innerSigningIn = events.OnSigningIn;
        events.OnSigningIn = async context =>
        {
            await innerSigningIn(context).ConfigureAwait(false);
            if (context.Principal?.Identity is not ClaimsIdentity identity)
            {
                return;
            }

            var service = context.HttpContext.RequestServices.GetRequiredService<SessionRevocationService>();
            var options = context.HttpContext.RequestServices.GetRequiredService<IOptions<SessionRevocationOptions>>().Value;
            if (service.GetSessionId(context.Principal) is not null)
            {
                return;
            }

            var userId = service.GetUserId(context.Principal);
            if (userId is null)
            {
                return;
            }

            var device = context.HttpContext.Request.Headers.UserAgent.ToString();
            var session = await service.StartSessionAsync(userId, string.IsNullOrEmpty(device) ? null : device, context.HttpContext.RequestAborted).ConfigureAwait(false);
            identity.AddClaim(new Claim(options.SessionIdClaimType, session.SessionId));
        };
    }
}

/// <summary>
/// Resolves the options of every JWT bearer and cookie scheme at host start, so an <c>EventsType</c> conflict
/// fails startup instead of surfacing as authentication failures on the first request.
/// </summary>
internal sealed class RevocationHookConflictCheck(
    IAuthenticationSchemeProvider schemes,
    IOptionsMonitor<JwtBearerOptions> jwtOptions,
    IOptionsMonitor<CookieAuthenticationOptions> cookieOptions) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        foreach (var scheme in await schemes.GetAllSchemesAsync().ConfigureAwait(false))
        {
            if (scheme.HandlerType == typeof(JwtBearerHandler))
            {
                _ = jwtOptions.Get(scheme.Name);
            }
            else if (scheme.HandlerType == typeof(CookieAuthenticationHandler))
            {
                _ = cookieOptions.Get(scheme.Name);
            }
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
