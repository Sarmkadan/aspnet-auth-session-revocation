# aspnet-auth-session-revocation

Immediate revocation of stateless JWT and cookie sessions in ASP.NET Core: logout everywhere, password change, compromised device.

## What

A small library that adds a session layer on top of ASP.NET Core authentication without giving up stateless tokens:

- **Session registry** (`ISessionRegistry`) - every sign-in gets a `sid` claim and a record with user id, device, issued-at and last-seen.
- **Revocation store** (`IRevocationStore`) - revoked session ids and per-user **revocation epochs** (`RevocationEpoch`, a "not-before" stamp). Ships with `InMemorySessionStore` and `SqliteSessionStore`.
- **Hot-path snapshot** (`RevocationSnapshot`) - a Bloom filter of revoked sessions plus the exact epoch table, rebuilt by a hosted service. A request only touches the store on a filter hit or when the snapshot is older than the configured staleness limit.
- **Authentication hooks** - `JwtBearerEvents.OnTokenValidated` and `CookieAuthenticationEvents.ValidatePrincipal` are chained automatically for every scheme; cookie sign-ins get a `sid` stamped in `OnSigningIn`.
- **Management API** (`MapSessionManagement()`) - list my sessions, revoke one, revoke all except current, revoke by user (admin). Guarded by authorization policies, errors are `ProblemDetails`.
- **Audit** - every revocation is logged through `ILogger` and delivered to all registered `IRevocationObserver`s.

## Why

A JWT is valid until it expires. A "logout" that deletes the token on the client does nothing against a stolen copy, and after a password change every old token keeps working. Short lifetimes plus refresh tokens shrink the window but do not close it. This library closes it with one cheap in-memory check per request.

## Install

```bash
dotnet add package AspNetAuthSessionRevocation
```

Targets .NET 10.

## Quick start

```csharp
builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o => { /* your validation parameters */ })
    .AddCookie();

builder.Services.AddSessionRevocation(o =>
{
    o.SnapshotRefreshInterval = TimeSpan.FromSeconds(5);
    o.MaxSnapshotStaleness = TimeSpan.FromSeconds(30);
});
builder.Services.AddSqliteSessionStore("Data Source=sessions.db");

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

// Issuing a JWT: start a session and put its id into the "sid" claim.
app.MapPost("/login", async (LoginRequest req, SessionRevocationService sessions, HttpContext http) =>
{
    // ... verify credentials ...
    var session = await sessions.StartSessionAsync(req.UserId, http.Request.Headers.UserAgent.ToString());
    return Results.Text(CreateJwt(sub: req.UserId, sid: session.SessionId));
});

// Password change: kill every token and cookie of the user, including ones without a sid.
app.MapPost("/password", async (ClaimsPrincipal user, SessionRevocationService sessions) =>
{
    // ... change password ...
    await sessions.RevokeUserAsync(sessions.GetUserId(user)!, actor: "self", reason: "password-change");
    return Results.NoContent();
});

app.MapSessionManagement(); // /sessions
```

Endpoints mapped by `MapSessionManagement("/sessions")`:

| Method | Route | Policy | Effect |
|---|---|---|---|
| GET | `/sessions` | `SessionRevocation.User` | Active sessions of the caller, `isCurrent` marks the calling one |
| DELETE | `/sessions/{sid}` | `SessionRevocation.User` | Revoke one of the caller's sessions (404 problem otherwise) |
| POST | `/sessions/revoke-others` | `SessionRevocation.User` | Revoke all of the caller's sessions except the current one |
| DELETE | `/sessions/users/{userId}` | `SessionRevocation.Admin` (role `session-admin`) | Revoke every session and stamp a new epoch |

Policies are registered only when no policy with the same name exists, so you can define your own.

### Auditing

```csharp
public sealed class AuditTrail : IRevocationObserver
{
    public Task OnRevokedAsync(RevocationEvent e, CancellationToken ct = default)
    {
        // e.Kind, e.UserId, e.SessionIds, e.Actor, e.Reason, e.OccurredAt
        return Task.CompletedTask;
    }
}

builder.Services.AddSingleton<IRevocationObserver, AuditTrail>();
```

### Consistency model

- Revocations made on a node are visible on that node immediately (the snapshot is rebuilt after each revocation).
- Other nodes sharing the same store see them after at most `SnapshotRefreshInterval`.
- If refreshes fail and the snapshot gets older than `MaxSnapshotStaleness`, checks go to the store directly instead of trusting old data.
- Epochs keep sub-second precision and cookies are compared against them exactly. JWT `iat` has whole-second precision, so a JWT issued in the same second as the epoch is accepted only when its `sid` session was registered at or after the epoch; a JWT without `sid` in that second is rejected.
- Credentials without an issue time (no `iat` claim and no cookie `IssuedUtc`) are rejected once the user has an epoch, because they cannot be shown to be newer than it.

## Roadmap

- v0.2: pluggable invalidation channel for cross-node push (Redis pub/sub, Postgres LISTEN/NOTIFY)
- Pruning of revoked session ids once the longest credential lifetime has passed
- Incremental snapshot refresh instead of full reloads
- EF Core store
- Out of scope: acting as an identity provider and issuing refresh tokens

## License

MIT, see [LICENSE](LICENSE).
