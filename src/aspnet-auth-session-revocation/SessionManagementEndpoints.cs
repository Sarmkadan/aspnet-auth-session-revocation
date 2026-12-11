using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AspNetAuthSessionRevocation;

/// <summary>A session as returned by the management API.</summary>
/// <param name="SessionId">The session id.</param>
/// <param name="Device">The device description.</param>
/// <param name="IssuedAt">When the session started.</param>
/// <param name="LastSeen">When it was last seen.</param>
/// <param name="IsCurrent">Whether this is the session making the request.</param>
public sealed record SessionView(string SessionId, string? Device, DateTimeOffset IssuedAt, DateTimeOffset LastSeen, bool IsCurrent);

/// <summary>Result of a bulk revocation.</summary>
/// <param name="Revoked">Number of sessions revoked.</param>
public sealed record RevokeResult(int Revoked);

/// <summary>
/// Maps the session management API.
/// </summary>
public static class SessionManagementEndpoints
{
    /// <summary>
    /// Maps <c>GET {prefix}</c> (my sessions), <c>DELETE {prefix}/{sid}</c> (revoke one of mine),
    /// <c>POST {prefix}/revoke-others</c> (all except current) and <c>DELETE {prefix}/users/{userId}</c> (admin).
    /// </summary>
    /// <param name="endpoints">The route builder.</param>
    /// <param name="prefix">Route prefix. Default <c>/sessions</c>.</param>
    public static RouteGroupBuilder MapSessionManagement(this IEndpointRouteBuilder endpoints, string prefix = "/sessions")
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var options = endpoints.ServiceProvider.GetRequiredService<IOptions<SessionRevocationOptions>>().Value;
        var group = endpoints.MapGroup(prefix).RequireAuthorization(options.UserPolicyName).WithMetadata(new SessionManagementMarker());

        group.MapGet("/", ListMineAsync);
        group.MapDelete("/{sessionId}", RevokeMineAsync);
        group.MapPost("/revoke-others", RevokeOthersAsync);
        group.MapDelete("/users/{userId}", RevokeUserAsync).RequireAuthorization(options.AdminPolicyName);
        return group;
    }

    private static async Task<Results<Ok<IReadOnlyList<SessionView>>, ProblemHttpResult>> ListMineAsync(
        ClaimsPrincipal user, SessionRevocationService service, ISessionRegistry registry, CancellationToken ct)
    {
        var userId = service.GetUserId(user);
        if (userId is null)
        {
            return MissingUser();
        }

        var current = service.GetSessionId(user);
        var sessions = await registry.ListByUserAsync(userId, false, ct).ConfigureAwait(false);
        IReadOnlyList<SessionView> views = sessions
            .Select(s => new SessionView(s.SessionId, s.Device, s.IssuedAt, s.LastSeen, string.Equals(s.SessionId, current, StringComparison.Ordinal)))
            .ToList();
        return TypedResults.Ok(views);
    }

    private static async Task<Results<NoContent, ProblemHttpResult>> RevokeMineAsync(
        string sessionId, ClaimsPrincipal user, SessionRevocationService service, ISessionRegistry registry, CancellationToken ct)
    {
        var userId = service.GetUserId(user);
        if (userId is null)
        {
            return MissingUser();
        }

        if (!IsAcceptableId(sessionId))
        {
            return SessionNotFound();
        }

        var session = await registry.GetAsync(sessionId, ct).ConfigureAwait(false);
        if (session is null || session.IsRevoked || !string.Equals(session.UserId, userId, StringComparison.Ordinal))
        {
            return SessionNotFound();
        }

        await service.RevokeSessionAsync(sessionId, userId, "user-revoked", ct).ConfigureAwait(false);
        return TypedResults.NoContent();
    }

    private static async Task<Results<Ok<RevokeResult>, ProblemHttpResult>> RevokeOthersAsync(
        ClaimsPrincipal user, SessionRevocationService service, CancellationToken ct)
    {
        var userId = service.GetUserId(user);
        if (userId is null)
        {
            return MissingUser();
        }

        var current = service.GetSessionId(user);
        if (current is null)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: "No current session", detail: "The credential carries no session id, so the current session cannot be kept.");
        }

        var count = await service.RevokeAllExceptAsync(userId, current, userId, "user-revoked-others", ct).ConfigureAwait(false);
        return TypedResults.Ok(new RevokeResult(count));
    }

    private static async Task<Results<Ok<RevokeResult>, ProblemHttpResult>> RevokeUserAsync(
        string userId, ClaimsPrincipal user, SessionRevocationService service, CancellationToken ct)
    {
        if (!IsAcceptableId(userId))
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: "Invalid user id", detail: "The user id must be 1 to 256 characters without control characters.");
        }

        var count = await service.RevokeUserAsync(userId, service.GetUserId(user), "admin-revoked", ct).ConfigureAwait(false);
        return TypedResults.Ok(new RevokeResult(count));
    }

    private static ProblemHttpResult MissingUser() =>
        TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: "Missing user id", detail: "The authenticated principal carries no user id claim.");

    private static ProblemHttpResult SessionNotFound() =>
        TypedResults.Problem(statusCode: StatusCodes.Status404NotFound, title: "Session not found", detail: "No active session with this id belongs to the current user.");

    private static bool IsAcceptableId(string value) =>
        value.Length is >= 1 and <= 256 && !value.Any(char.IsControl);
}
