using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using AspNetAuthSessionRevocation.TestApp;

namespace AspNetAuthSessionRevocation.Tests;

public class ManagementApiEdgeCaseTests
{
    [Fact]
    public async Task List_without_user_id_claim_returns_problem_400()
    {
        await using var app = new RevocationAppFactory();
        var token = MintToken(new Dictionary<string, object> { ["name"] = "alice" });
        var client = WithBearer(app.CreateClient(), token);

        var response = await client.GetAsync("/sessions");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var problem = await response.Content.ReadFromJsonAsync<ProblemDetails>();
        Assert.Equal("Missing user id", problem!.Title);
    }

    [Fact]
    public async Task Revoke_others_without_sid_returns_problem_400()
    {
        await using var app = new RevocationAppFactory();
        var other = await app.LoginJwtAsync("alice");
        var sidless = WithBearer(app.CreateClient(), TestTokens.Create("alice", null, app.Time.GetUtcNow()));

        var response = await sidless.PostAsync("/sessions/revoke-others", null);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var problem = await response.Content.ReadFromJsonAsync<ProblemDetails>();
        Assert.Equal("No current session", problem!.Title);
        Assert.Equal(HttpStatusCode.OK, (await other.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Revoking_already_revoked_session_returns_404()
    {
        await using var app = new RevocationAppFactory();
        var laptop = await app.LoginJwtAsync("alice");
        var phone = await app.LoginJwtAsync("alice");
        var phoneSid = await phone.GetStringAsync("/me");
        Assert.Equal(HttpStatusCode.NoContent, (await laptop.DeleteAsync($"/sessions/{phoneSid}")).StatusCode);

        var second = await laptop.DeleteAsync($"/sessions/{phoneSid}");

        Assert.Equal(HttpStatusCode.NotFound, second.StatusCode);
        Assert.Equal("application/problem+json", second.Content.Headers.ContentType?.MediaType);
        var problem = await second.Content.ReadFromJsonAsync<ProblemDetails>();
        Assert.Equal("Session not found", problem!.Title);
    }

    [Fact]
    public async Task Revoking_unknown_session_returns_404()
    {
        await using var app = new RevocationAppFactory();
        var laptop = await app.LoginJwtAsync("alice");

        var response = await laptop.DeleteAsync("/sessions/no-such-session");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        var problem = await response.Content.ReadFromJsonAsync<ProblemDetails>();
        Assert.Equal("Session not found", problem!.Title);
        Assert.Equal(HttpStatusCode.OK, (await laptop.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Revoking_own_current_session_returns_204_then_401()
    {
        await using var app = new RevocationAppFactory();
        var laptop = await app.LoginJwtAsync("alice");
        var currentSid = await laptop.GetStringAsync("/me");

        var revoke = await laptop.DeleteAsync($"/sessions/{currentSid}");

        Assert.Equal(HttpStatusCode.NoContent, revoke.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await laptop.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Revoked_sessions_are_not_listed()
    {
        await using var app = new RevocationAppFactory();
        var laptop = await app.LoginJwtAsync("alice");
        var phone = await app.LoginJwtAsync("alice");
        var tablet = await app.LoginJwtAsync("alice");
        var phoneSid = await phone.GetStringAsync("/me");
        var tabletSid = await tablet.GetStringAsync("/me");
        Assert.Equal(HttpStatusCode.NoContent, (await laptop.DeleteAsync($"/sessions/{phoneSid}")).StatusCode);

        var sessions = await laptop.GetFromJsonAsync<List<SessionView>>("/sessions");

        Assert.NotNull(sessions);
        Assert.Equal(2, sessions.Count);
        Assert.DoesNotContain(sessions, s => s.SessionId == phoneSid);
        Assert.Contains(sessions, s => s.SessionId == tabletSid);
    }

    [Fact]
    public async Task List_is_newest_first()
    {
        await using var app = new RevocationAppFactory();
        var older = await app.LoginJwtAsync("alice");
        app.Time.Advance(TimeSpan.FromMinutes(1));
        var newer = await app.LoginJwtAsync("alice");
        var newerSid = await newer.GetStringAsync("/me");

        var sessions = await older.GetFromJsonAsync<List<SessionView>>("/sessions");

        Assert.NotNull(sessions);
        Assert.Equal(2, sessions.Count);
        Assert.Equal(newerSid, sessions[0].SessionId);
    }

    [Fact]
    public async Task Admin_revoke_of_user_without_sessions_returns_zero_and_stamps_epoch()
    {
        await using var app = new RevocationAppFactory();
        var admin = await app.LoginJwtAsync("root", role: "session-admin");

        var response = await admin.DeleteAsync("/sessions/users/ghost");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var result = await response.Content.ReadFromJsonAsync<RevokeResult>();
        Assert.Equal(0, result!.Revoked);
        Assert.NotNull(await app.Services.GetRequiredService<IRevocationStore>().GetEpochAsync("ghost"));
    }

    [Fact]
    public async Task Custom_prefix_is_honoured()
    {
        await using var app = await BuildHostAsync(prefix: "/api/me/sessions");
        var session = await app.Services.GetRequiredService<SessionRevocationService>().StartSessionAsync("alice", null);
        var client = WithBearer(app.GetTestClient(), TestTokens.Create("alice", session.SessionId, DateTimeOffset.UtcNow));

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/me/sessions")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/sessions")).StatusCode);
    }

    [Fact]
    public async Task App_defined_admin_policy_wins_when_registered_before()
    {
        await using var app = await BuildHostAsync(
            beforeRevocation: b => b.Services.AddAuthorization(o =>
                o.AddPolicy(AdminPolicy, p => p.RequireRole("ops"))));

        await AssertOpsAdminPolicyAsync(app);
    }

    [Fact]
    public async Task App_defined_admin_policy_wins_when_registered_after()
    {
        await using var app = await BuildHostAsync(
            afterRevocation: b => b.Services.AddAuthorization(o =>
                o.AddPolicy(AdminPolicy, p => p.RequireRole("ops"))));

        await AssertOpsAdminPolicyAsync(app);
    }

    [Fact]
    public async Task Custom_admin_role_option_is_used()
    {
        await using var app = new RevocationAppFactory
        {
            ConfigureRevocation = o => o.AdminRole = "security",
        };
        var security = await app.LoginJwtAsync("root", role: "security");
        var sessionAdmin = await app.LoginJwtAsync("root2", role: "session-admin");

        Assert.Equal(HttpStatusCode.OK, (await security.DeleteAsync("/sessions/users/ghost")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await sessionAdmin.DeleteAsync("/sessions/users/ghost")).StatusCode);
    }

    private const string AdminPolicy = "SessionRevocation.Admin";

    private static async Task AssertOpsAdminPolicyAsync(WebApplication app)
    {
        var sessions = app.Services.GetRequiredService<SessionRevocationService>();
        await sessions.StartSessionAsync("alice", null);
        var ops = WithBearer(app.GetTestClient(), TestTokens.Create("ops-user", null, DateTimeOffset.UtcNow, role: "ops"));
        var sessionAdmin = WithBearer(app.GetTestClient(), TestTokens.Create("root", null, DateTimeOffset.UtcNow, role: "session-admin"));

        Assert.Equal(HttpStatusCode.Forbidden, (await sessionAdmin.DeleteAsync("/sessions/users/alice")).StatusCode);

        var response = await ops.DeleteAsync("/sessions/users/alice");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(1, (await response.Content.ReadFromJsonAsync<RevokeResult>())!.Revoked);
    }

    private static async Task<WebApplication> BuildHostAsync(
        Action<WebApplicationBuilder>? beforeRevocation = null,
        Action<WebApplicationBuilder>? afterRevocation = null,
        string prefix = "/sessions")
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        beforeRevocation?.Invoke(builder);

        builder.Services
            .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddJwtBearer(o =>
            {
                o.MapInboundClaims = false;
                o.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidIssuer = TestTokens.Issuer,
                    ValidAudience = TestTokens.Audience,
                    IssuerSigningKey = TestTokens.SigningKey,
                    ValidateLifetime = false,
                    NameClaimType = "sub",
                    RoleClaimType = "role",
                };
            });

        builder.Services.AddSessionRevocation();
        afterRevocation?.Invoke(builder);

        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapSessionManagement(prefix);
        await app.StartAsync();
        return app;
    }

    private static string MintToken(Dictionary<string, object> claims)
    {
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = TestTokens.Issuer,
            Audience = TestTokens.Audience,
            Claims = claims,
            SigningCredentials = new SigningCredentials(TestTokens.SigningKey, SecurityAlgorithms.HmacSha256),
        };
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(descriptor);
    }

    private static HttpClient WithBearer(HttpClient client, string token)
    {
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }
}
