using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;

namespace AspNetAuthSessionRevocation;

/// <summary>Endpoint metadata that marks the session management API for <c>Cache-Control: no-store</c>.</summary>
internal sealed class SessionManagementMarker;

/// <summary>
/// Adds <c>Cache-Control: no-store</c> to responses of endpoints carrying <see cref="SessionManagementMarker"/>.
/// It runs inside the authorization middleware, so 401 and 403 responses produced there are covered as well.
/// </summary>
internal sealed class SessionManagementCacheControlHandler(IAuthorizationMiddlewareResultHandler inner) : IAuthorizationMiddlewareResultHandler
{
    public Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult authorizeResult)
    {
        if (context.GetEndpoint()?.Metadata.GetMetadata<SessionManagementMarker>() is not null)
        {
            context.Response.OnStarting(static state =>
            {
                ((HttpContext)state).Response.Headers.CacheControl = "no-store";
                return Task.CompletedTask;
            }, context);
        }

        return inner.HandleAsync(next, context, policy, authorizeResult);
    }
}
