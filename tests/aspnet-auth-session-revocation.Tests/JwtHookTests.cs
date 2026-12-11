using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using AspNetAuthSessionRevocation.TestApp;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AspNetAuthSessionRevocation.Tests;

public class JwtHookTests
{
    private const string PartnerScheme = "Partner";

    [Fact]
    public async Task App_token_validated_handler_runs_before_revocation_check()
    {
        var handlerRuns = 0;
        await using var factory = new RevocationAppFactory().WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o =>
            {
                o.Events ??= new JwtBearerEvents();
                o.Events.OnTokenValidated = context =>
                {
                    handlerRuns++;
                    ((ClaimsIdentity)context.Principal!.Identity!).AddClaim(new Claim("tenant", "t1"));
                    return Task.CompletedTask;
                };
            })));
        var valid = await MintAsync(factory.Services, "alice");
        var revoked = await MintAsync(factory.Services, "alice");
        await factory.Services.GetRequiredService<SessionRevocationService>().RevokeSessionAsync(revoked.Sid);

        var validResponse = await BearerClient(factory, valid.Token).GetAsync("/me");
        var revokedResponse = await BearerClient(factory, revoked.Token).GetAsync("/me");

        Assert.Equal(HttpStatusCode.OK, validResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, revokedResponse.StatusCode);
        Assert.Equal(2, handlerRuns);
    }

    [Fact]
    public async Task App_handler_failure_short_circuits_the_check()
    {
        await using var factory = new RevocationAppFactory().WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o =>
            {
                o.Events ??= new JwtBearerEvents();
                o.Events.OnTokenValidated = context =>
                {
                    context.Fail("nope");
                    return Task.CompletedTask;
                };
            })));
        var time = Clock(factory.Services);
        var registry = factory.Services.GetRequiredService<ISessionRegistry>();
        var token = await MintAsync(factory.Services, "alice");
        var seen = await registry.GetAsync(token.Sid);
        Assert.NotNull(seen);
        var before = seen.LastSeen;

        time.Advance(TimeSpan.FromMinutes(2));
        var response = await BearerClient(factory, token.Token).GetAsync("/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(before, (await registry.GetAsync(token.Sid))!.LastSeen);
    }

    [Fact]
    public async Task App_handler_no_result_short_circuits_the_check()
    {
        await using var factory = new RevocationAppFactory().WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o =>
            {
                o.Events ??= new JwtBearerEvents();
                o.Events.OnTokenValidated = context =>
                {
                    context.NoResult();
                    return Task.CompletedTask;
                };
            })));
        var time = Clock(factory.Services);
        var registry = factory.Services.GetRequiredService<ISessionRegistry>();
        var token = await MintAsync(factory.Services, "alice");
        var seen = await registry.GetAsync(token.Sid);
        Assert.NotNull(seen);
        var before = seen.LastSeen;

        time.Advance(TimeSpan.FromMinutes(2));
        var response = await BearerClient(factory, token.Token).GetAsync("/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(before, (await registry.GetAsync(token.Sid))!.LastSeen);
    }

    [Fact]
    public async Task Named_scheme_is_hooked()
    {
        await using var app = await StartSchemesHostAsync();
        var sessions = app.Services.GetRequiredService<SessionRevocationService>();
        var revoked = await MintAsync(app.Services, "alice");
        var fresh = await MintAsync(app.Services, "alice");
        await sessions.RevokeSessionAsync(revoked.Sid);
        var client = app.GetTestClient();

        Assert.Equal(HttpStatusCode.Unauthorized, (await PartnerGetAsync(client, revoked.Token)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PartnerGetAsync(client, fresh.Token)).StatusCode);
    }

    [Fact]
    public async Task Mapped_inbound_claims_still_resolve_sid_and_user()
    {
        await using var factory = new RevocationAppFactory().WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o =>
            {
                o.MapInboundClaims = true;
                o.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidIssuer = TestTokens.Issuer,
                    ValidAudience = TestTokens.Audience,
                    IssuerSigningKey = TestTokens.SigningKey,
                    ValidateLifetime = false,
                };
            })));
        var sessions = factory.Services.GetRequiredService<SessionRevocationService>();
        var current = await MintAsync(factory.Services, "alice");
        var revoked = await MintAsync(factory.Services, "alice");
        await sessions.RevokeSessionAsync(revoked.Sid);

        var client = BearerClient(factory, current.Token);
        var list = await client.GetFromJsonAsync<List<SessionView>>("/sessions");
        var revokedResponse = await BearerClient(factory, revoked.Token).GetAsync("/me");

        Assert.Equal(HttpStatusCode.Unauthorized, revokedResponse.StatusCode);
        Assert.NotNull(list);
        var self = Assert.Single(list, s => s.IsCurrent);
        Assert.Equal(current.Sid, self.SessionId);
    }

    [Fact]
    public async Task Token_without_iat_is_accepted_when_user_has_no_epoch()
    {
        await using var factory = new RevocationAppFactory();
        var session = await factory.Services.GetRequiredService<SessionRevocationService>().StartSessionAsync("alice", null);
        var token = MintWithoutIssuedAt("alice", session.SessionId);

        var response = await BearerClient(factory, token).GetAsync("/me");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Token_iat_is_compared_with_epoch()
    {
        await using var factory = new RevocationAppFactory();
        var time = Clock(factory.Services);
        var sessions = factory.Services.GetRequiredService<SessionRevocationService>();
        var old = await MintAsync(factory.Services, "alice");

        time.Advance(TimeSpan.FromSeconds(3));
        await sessions.RevokeUserAsync("alice");
        time.Advance(TimeSpan.FromSeconds(1));
        var fresh = await MintAsync(factory.Services, "alice");

        Assert.Equal(HttpStatusCode.Unauthorized, (await BearerClient(factory, old.Token).GetAsync("/me")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await BearerClient(factory, fresh.Token).GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Rejected_request_does_not_reach_the_endpoint()
    {
        await using var app = await StartSchemesHostAsync();
        var sessions = app.Services.GetRequiredService<SessionRevocationService>();
        var hits = app.Services.GetRequiredService<EndpointHits>();
        var token = await MintAsync(app.Services, "alice");
        await sessions.RevokeSessionAsync(token.Sid);

        var response = await GetWithBearerAsync(app.GetTestClient(), "/me", token.Token);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(0, hits.Count);
    }

    private sealed record MintedToken(string Sid, string Token);

    private sealed class EndpointHits
    {
        public int Count { get; set; }
    }

    private static FakeTimeProvider Clock(IServiceProvider services) => (FakeTimeProvider)services.GetRequiredService<TimeProvider>();

    private static async Task<MintedToken> MintAsync(IServiceProvider services, string user)
    {
        var session = await services.GetRequiredService<SessionRevocationService>().StartSessionAsync(user, null);
        var token = TestTokens.Create(user, session.SessionId, services.GetRequiredService<TimeProvider>().GetUtcNow());
        return new MintedToken(session.SessionId, token);
    }

    /// <summary>Creates a JWT whose payload has no <c>iat</c> claim, signed with the test key.</summary>
    private static string MintWithoutIssuedAt(string user, string sid)
    {
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = TestTokens.Issuer,
            Audience = TestTokens.Audience,
            Claims = new Dictionary<string, object> { ["sub"] = user, ["sid"] = sid },
            SigningCredentials = new SigningCredentials(TestTokens.SigningKey, SecurityAlgorithms.HmacSha256),
        };
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(descriptor);
    }

    private static HttpClient BearerClient(WebApplicationFactory<Program> factory, string token)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    private static Task<HttpResponseMessage> PartnerGetAsync(HttpClient client, string token) =>
        GetWithBearerAsync(client, "/partner/me", token);

    private static Task<HttpResponseMessage> GetWithBearerAsync(HttpClient client, string path, string token)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client.SendAsync(request);
    }

    private static TokenValidationParameters ValidationParameters() => new()
    {
        ValidIssuer = TestTokens.Issuer,
        ValidAudience = TestTokens.Audience,
        IssuerSigningKey = TestTokens.SigningKey,
        ValidateLifetime = false,
    };

    /// <summary>
    /// Builds a minimal host with a default and a <c>Partner</c> JWT bearer scheme. <c>/me</c> uses the default scheme,
    /// <c>/partner/me</c> the named one; both count their hits in <see cref="EndpointHits"/>.
    /// </summary>
    private static async Task<WebApplication> StartSchemesHostAsync()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();

        var time = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 8, 0, 0, TimeSpan.Zero));
        builder.Services.AddSingleton(time);
        builder.Services.AddSingleton<TimeProvider>(time);
        builder.Services.AddSingleton<EndpointHits>();

        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddJwtBearer(o => o.TokenValidationParameters = ValidationParameters())
            .AddJwtBearer(PartnerScheme, o => o.TokenValidationParameters = ValidationParameters());

        builder.Services.AddSessionRevocation();

        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();

        app.MapGet("/me", (EndpointHits hits) =>
        {
            hits.Count++;
            return Results.Ok();
        }).RequireAuthorization();

        app.MapGet("/partner/me", (EndpointHits hits) =>
        {
            hits.Count++;
            return Results.Ok();
        }).RequireAuthorization(p => p.AddAuthenticationSchemes(PartnerScheme).RequireAuthenticatedUser());

        await app.StartAsync();
        return app;
    }
}
