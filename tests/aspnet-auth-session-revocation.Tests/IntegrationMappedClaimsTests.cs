using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using AspNetAuthSessionRevocation.TestApp;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AspNetAuthSessionRevocation.Tests;

/// <summary>
/// End-to-end checks with the JWT bearer default claim mapping (<c>MapInboundClaims = true</c>), where
/// <c>sub</c> and <c>sid</c> arrive as <c>ClaimTypes.NameIdentifier</c> and <c>ClaimTypes.Sid</c>.
/// </summary>
public class IntegrationMappedClaimsTests
{
    private static RevocationAppFactory CreateMappedApp() => new()
    {
        ConfigureExtraServices = services => services.PostConfigure<JwtBearerOptions>(
            JwtBearerDefaults.AuthenticationScheme, o => o.MapInboundClaims = true),
    };

    [Fact]
    public async Task Mapped_claims_revocation_by_session_works()
    {
        await using var app = CreateMappedApp();
        AssertMappingIsActive(app);
        var client = await app.LoginJwtAsync("alice");
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/me")).StatusCode);
        var ownSid = await GetCurrentSessionIdAsync(client);

        var revoke = await client.DeleteAsync($"/sessions/{ownSid}");

        Assert.Equal(HttpStatusCode.NoContent, revoke.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Mapped_claims_epoch_revocation_works()
    {
        await using var app = CreateMappedApp();
        AssertMappingIsActive(app);
        var legacy = app.CreateClient();
        legacy.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
            "Bearer", TestTokens.Create("alice", null, app.Time.GetUtcNow()));
        Assert.Equal(HttpStatusCode.OK, (await legacy.GetAsync("/me")).StatusCode);

        app.Time.Advance(TimeSpan.FromSeconds(1));
        await app.Services.GetRequiredService<SessionRevocationService>().RevokeUserAsync("alice", reason: "password-change");

        Assert.Equal(HttpStatusCode.Unauthorized, (await legacy.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Mapped_claims_list_sessions_marks_current()
    {
        await using var app = CreateMappedApp();
        AssertMappingIsActive(app);
        var laptop = await app.LoginJwtAsync("alice");
        await app.LoginJwtAsync("alice");
        var laptopSid = await GetCurrentSessionIdAsync(laptop);

        var sessions = await laptop.GetFromJsonAsync<List<SessionView>>("/sessions");

        Assert.NotNull(sessions);
        Assert.Equal(2, sessions.Count);
        Assert.Equal(laptopSid, Assert.Single(sessions, s => s.IsCurrent).SessionId);
    }

    private static void AssertMappingIsActive(RevocationAppFactory app)
    {
        var options = app.Services.GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
            .Get(JwtBearerDefaults.AuthenticationScheme);
        Assert.True(options.MapInboundClaims);
    }

    private static async Task<string> GetCurrentSessionIdAsync(HttpClient client)
    {
        var sessions = await client.GetFromJsonAsync<List<SessionView>>("/sessions");
        return Assert.Single(sessions!, s => s.IsCurrent).SessionId;
    }
}
