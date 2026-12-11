using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using AspNetAuthSessionRevocation.TestApp;
using Microsoft.Extensions.DependencyInjection;

namespace AspNetAuthSessionRevocation.Tests;

/// <summary>End-to-end checks with non-default <see cref="SessionRevocationOptions"/> values.</summary>
public class CustomOptionsTests
{
    [Fact]
    public async Task Custom_session_claim_type_is_used()
    {
        await using var app = new RevocationAppFactory { ConfigureRevocation = o => o.SessionIdClaimType = "session_id" };
        var sessions = app.Services.GetRequiredService<SessionRevocationService>();
        var session = await sessions.StartSessionAsync("alice", "test-agent");
        var token = TestTokens.Create("alice", session.SessionId, app.Time.GetUtcNow(), sessionClaimName: "session_id");
        var client = WithBearer(app.CreateClient(), token);

        var listed = await client.GetAsync("/sessions");

        Assert.Equal(HttpStatusCode.OK, listed.StatusCode);
        var views = await listed.Content.ReadFromJsonAsync<List<SessionView>>();
        Assert.True(Assert.Single(views!).IsCurrent);

        Assert.True(await sessions.RevokeSessionAsync(session.SessionId));

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/sessions")).StatusCode);
    }

    [Fact]
    public async Task Custom_user_claim_type_is_used()
    {
        await using var app = new RevocationAppFactory { ConfigureRevocation = o => o.UserIdClaimType = "uid" };
        var sessions = app.Services.GetRequiredService<SessionRevocationService>();
        var session = await sessions.StartSessionAsync("alice", "test-agent");
        var token = TestTokens.Create(
            user: null,
            session.SessionId,
            app.Time.GetUtcNow(),
            extraClaims: new Dictionary<string, object> { ["uid"] = "alice" });
        var client = WithBearer(app.CreateClient(), token);
        var before = await client.GetAsync("/sessions");
        Assert.Equal(HttpStatusCode.OK, before.StatusCode);
        var views = await before.Content.ReadFromJsonAsync<List<SessionView>>();
        Assert.Equal(session.SessionId, Assert.Single(views!).SessionId);

        app.Time.Advance(TimeSpan.FromSeconds(1));
        await sessions.RevokeUserAsync("alice", reason: "password-change");

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/sessions")).StatusCode);
    }

    [Fact]
    public async Task Admin_role_name_is_configurable()
    {
        await using var app = new RevocationAppFactory { ConfigureRevocation = o => o.AdminRole = "ops" };
        await app.LoginJwtAsync("alice");
        var legacyAdmin = await app.LoginJwtAsync("carol", "session-admin");
        var ops = await app.LoginJwtAsync("dave", "ops");

        Assert.Equal(HttpStatusCode.Forbidden, (await legacyAdmin.DeleteAsync("/sessions/users/alice")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await ops.DeleteAsync("/sessions/users/alice")).StatusCode);
    }

    [Fact]
    public async Task Custom_policy_names_do_not_break_endpoints()
    {
        await using var app = new RevocationAppFactory
        {
            ConfigureRevocation = o =>
            {
                o.UserPolicyName = "my.user";
                o.AdminPolicyName = "my.admin";
            },
        };
        await app.LoginJwtAsync("bob");
        var user = await app.LoginJwtAsync("alice");
        var admin = await app.LoginJwtAsync("carol", "session-admin");

        Assert.Equal(HttpStatusCode.Unauthorized, (await app.CreateClient().GetAsync("/sessions")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await user.GetAsync("/sessions")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await user.DeleteAsync("/sessions/users/bob")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.DeleteAsync("/sessions/users/bob")).StatusCode);
    }

    [Fact]
    public async Task Management_prefix_is_configurable()
    {
        await using var app = new RevocationAppFactory();
        var client = await app.LoginJwtAsync("alice");

        var viaAccount = await client.GetAsync("/account/sessions");
        var viaDefault = await client.GetAsync("/sessions");

        Assert.Equal(HttpStatusCode.OK, viaAccount.StatusCode);
        Assert.Equal(HttpStatusCode.OK, viaDefault.StatusCode);
        var accountViews = await viaAccount.Content.ReadFromJsonAsync<List<SessionView>>();
        var defaultViews = await viaDefault.Content.ReadFromJsonAsync<List<SessionView>>();
        Assert.Equal(Assert.Single(defaultViews!).SessionId, Assert.Single(accountViews!).SessionId);
        Assert.True(Assert.Single(accountViews!).IsCurrent);
    }

    private static HttpClient WithBearer(HttpClient client, string token)
    {
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }
}
