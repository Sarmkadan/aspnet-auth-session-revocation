using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc;
using AspNetAuthSessionRevocation.TestApp;
using Microsoft.Extensions.DependencyInjection;

namespace AspNetAuthSessionRevocation.Tests;

public class IntegrationTests
{
    [Fact]
    public async Task Valid_token_is_accepted_and_carries_sid()
    {
        await using var app = new RevocationAppFactory();
        var client = await app.LoginJwtAsync("alice");

        var response = await client.GetAsync("/me");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(string.IsNullOrEmpty(await response.Content.ReadAsStringAsync()));
    }

    [Fact]
    public async Task List_sessions_marks_current_one()
    {
        await using var app = new RevocationAppFactory();
        var laptop = await app.LoginJwtAsync("alice");
        await app.LoginJwtAsync("alice");
        await app.LoginJwtAsync("bob");
        var currentSid = await laptop.GetStringAsync("/me");

        var sessions = await laptop.GetFromJsonAsync<List<SessionView>>("/sessions");

        Assert.NotNull(sessions);
        Assert.Equal(2, sessions.Count);
        Assert.Equal(currentSid, Assert.Single(sessions, s => s.IsCurrent).SessionId);
    }

    [Fact]
    public async Task Revoking_own_session_kills_that_token_immediately()
    {
        await using var app = new RevocationAppFactory();
        var laptop = await app.LoginJwtAsync("alice");
        var phone = await app.LoginJwtAsync("alice");
        var phoneSid = await phone.GetStringAsync("/me");

        var revoke = await laptop.DeleteAsync($"/sessions/{phoneSid}");

        Assert.Equal(HttpStatusCode.NoContent, revoke.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await phone.GetAsync("/me")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await laptop.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Revoking_someone_elses_session_returns_problem_404()
    {
        await using var app = new RevocationAppFactory();
        var alice = await app.LoginJwtAsync("alice");
        var bob = await app.LoginJwtAsync("bob");
        var bobSid = await bob.GetStringAsync("/me");

        var response = await alice.DeleteAsync($"/sessions/{bobSid}");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var problem = await response.Content.ReadFromJsonAsync<ProblemDetails>();
        Assert.Equal("Session not found", problem!.Title);
        Assert.Equal(HttpStatusCode.OK, (await bob.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Revoke_others_keeps_only_the_calling_session()
    {
        await using var app = new RevocationAppFactory();
        var laptop = await app.LoginJwtAsync("alice");
        var phone = await app.LoginJwtAsync("alice");
        var tablet = await app.LoginJwtAsync("alice");

        var result = await (await laptop.PostAsync("/sessions/revoke-others", null)).Content.ReadFromJsonAsync<RevokeResult>();

        Assert.Equal(2, result!.Revoked);
        Assert.Equal(HttpStatusCode.OK, (await laptop.GetAsync("/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await phone.GetAsync("/me")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await tablet.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Management_api_requires_authentication()
    {
        await using var app = new RevocationAppFactory();

        var response = await app.CreateClient().GetAsync("/sessions");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Revoke_by_user_is_admin_only()
    {
        await using var app = new RevocationAppFactory();
        var alice = await app.LoginJwtAsync("alice");
        var mallory = await app.LoginJwtAsync("mallory");
        var admin = await app.LoginJwtAsync("root", role: "session-admin");

        Assert.Equal(HttpStatusCode.Forbidden, (await mallory.DeleteAsync("/sessions/users/alice")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await alice.GetAsync("/me")).StatusCode);

        var result = await (await admin.DeleteAsync("/sessions/users/alice")).Content.ReadFromJsonAsync<RevokeResult>();

        Assert.Equal(1, result!.Revoked);
        Assert.Equal(HttpStatusCode.Unauthorized, (await alice.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Epoch_kills_tokens_without_sid_and_allows_later_sign_in()
    {
        await using var app = new RevocationAppFactory();
        var legacy = app.CreateClient();
        legacy.DefaultRequestHeaders.Authorization = new("Bearer", TestTokens.Create("alice", null, app.Time.GetUtcNow()));
        Assert.Equal(HttpStatusCode.OK, (await legacy.GetAsync("/me")).StatusCode);

        app.Time.Advance(TimeSpan.FromSeconds(3));
        await app.Services.GetRequiredService<SessionRevocationService>().RevokeUserAsync("alice", reason: "password-change");
        var fresh = await app.LoginJwtAsync("alice");

        Assert.Equal(HttpStatusCode.Unauthorized, (await legacy.GetAsync("/me")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await fresh.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Sid_less_token_minted_200ms_before_logout_everywhere_in_the_same_second_is_rejected()
    {
        await using var app = new RevocationAppFactory();
        app.Time.Advance(TimeSpan.FromMilliseconds(300));
        var legacy = app.CreateClient();
        legacy.DefaultRequestHeaders.Authorization = new("Bearer", TestTokens.Create("alice", null, app.Time.GetUtcNow()));
        Assert.Equal(HttpStatusCode.OK, (await legacy.GetAsync("/me")).StatusCode);

        app.Time.Advance(TimeSpan.FromMilliseconds(200));
        await app.Services.GetRequiredService<SessionRevocationService>().RevokeUserAsync("alice", reason: "logout-everywhere");

        Assert.Equal(HttpStatusCode.Unauthorized, (await legacy.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Sign_in_200ms_after_logout_everywhere_in_the_same_second_is_accepted()
    {
        await using var app = new RevocationAppFactory();
        app.Time.Advance(TimeSpan.FromMilliseconds(500));
        await app.Services.GetRequiredService<SessionRevocationService>().RevokeUserAsync("alice", reason: "logout-everywhere");
        app.Time.Advance(TimeSpan.FromMilliseconds(200));

        var fresh = await app.LoginJwtAsync("alice");

        Assert.Equal(HttpStatusCode.OK, (await fresh.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Cookie_sign_in_stamps_sid_and_revocation_rejects_cookie()
    {
        await using var app = new RevocationAppFactory();
        var browser = app.CreateClient();
        (await browser.PostAsync("/login/cookie?user=carol", null)).EnsureSuccessStatusCode();

        var sid = await browser.GetStringAsync("/cookie/me");
        Assert.False(string.IsNullOrEmpty(sid));
        var registry = app.Services.GetRequiredService<ISessionRegistry>();
        Assert.Equal("carol", (await registry.GetAsync(sid))!.UserId);

        await app.Services.GetRequiredService<SessionRevocationService>().RevokeSessionAsync(sid);

        var response = await browser.GetAsync("/cookie/me");
        Assert.NotEqual(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Hosted_service_picks_up_revocations_written_by_another_node()
    {
        await using var app = new RevocationAppFactory
        {
            ConfigureRevocation = o =>
            {
                o.SnapshotRefreshInterval = TimeSpan.FromSeconds(5);
                o.MaxSnapshotStaleness = TimeSpan.FromHours(1);
            },
        };
        var client = await app.LoginJwtAsync("alice");
        var sid = await client.GetStringAsync("/me");
        var provider = app.Services.GetRequiredService<RevocationSnapshotProvider>();
        await provider.RefreshAsync();

        await app.Services.GetRequiredService<IRevocationStore>().RevokeSessionAsync(sid, app.Time.GetUtcNow());
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/me")).StatusCode);

        var before = provider.Current;
        app.Time.Advance(TimeSpan.FromSeconds(6));
        for (var i = 0; i < 100 && ReferenceEquals(before, provider.Current); i++)
        {
            await Task.Delay(20);
        }

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/me")).StatusCode);
    }
}
