using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

namespace AspNetAuthSessionRevocation.Tests;

public class CookieHookTests
{
    private const string DefaultCookieName = ".AspNetCore.Cookies";
    private const string AdminScheme = "Admin";

    [Fact]
    public async Task Sign_in_registers_session_with_user_agent_as_device()
    {
        await using var app = await StartHostAsync();
        var browser = app.GetTestClient();

        var cookie = CookieFrom(await LoginAsync(browser, user: "carol", userAgent: "UnitTest/1.0"));
        var sid = await SessionIdAsync(browser, cookie);

        var session = await app.Services.GetRequiredService<ISessionRegistry>().GetAsync(sid);
        Assert.NotNull(session);
        Assert.Equal("carol", session.UserId);
        Assert.Equal("UnitTest/1.0", session.Device);
    }

    [Fact]
    public async Task Sign_in_without_user_agent_stores_null_device()
    {
        await using var app = await StartHostAsync();
        var browser = app.GetTestClient();

        var cookie = CookieFrom(await LoginAsync(browser, user: "carol"));
        var sid = await SessionIdAsync(browser, cookie);

        var session = await app.Services.GetRequiredService<ISessionRegistry>().GetAsync(sid);
        Assert.NotNull(session);
        Assert.Null(session.Device);
    }

    [Fact]
    public async Task Existing_sid_claim_is_kept_and_no_session_is_registered()
    {
        await using var app = await StartHostAsync();
        var browser = app.GetTestClient();
        var cookie = CookieFrom(await LoginAsync(browser, user: "carol", sid: "external-1"));

        var sid = await SessionIdAsync(browser, cookie);

        Assert.Equal("external-1", sid);
        var registry = app.Services.GetRequiredService<ISessionRegistry>();
        Assert.Empty(await registry.ListByUserAsync("carol"));
    }

    [Fact]
    public async Task Principal_without_user_id_gets_no_sid_but_is_authenticated()
    {
        await using var app = await StartHostAsync();
        var browser = app.GetTestClient();
        var cookie = CookieFrom(await LoginAsync(browser));

        var response = await GetWithCookieAsync(browser, "/me", cookie);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(string.Empty, await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Revoked_session_gets_401_and_cookie_is_cleared()
    {
        await using var app = await StartHostAsync();
        var browser = app.GetTestClient();
        var cookie = CookieFrom(await LoginAsync(browser, user: "carol"));
        var sid = await SessionIdAsync(browser, cookie);
        await app.Services.GetRequiredService<SessionRevocationService>().RevokeSessionAsync(sid);

        var response = await GetWithCookieAsync(browser, "/me", cookie);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains(
            response.Headers.GetValues("Set-Cookie"),
            v => v.StartsWith(DefaultCookieName + "=", StringComparison.Ordinal) && v.Contains("expires=Thu, 01 Jan 1970", StringComparison.Ordinal));
    }

    [Fact]
    public async Task User_epoch_rejects_older_cookie_and_allows_new_sign_in()
    {
        await using var app = await StartHostAsync();
        var browser = app.GetTestClient();
        var oldCookie = CookieFrom(await LoginAsync(browser, user: "carol"));
        Assert.Equal(HttpStatusCode.OK, (await GetWithCookieAsync(browser, "/me", oldCookie)).StatusCode);

        app.Services.GetRequiredService<FakeTimeProvider>().Advance(TimeSpan.FromSeconds(3));
        await app.Services.GetRequiredService<SessionRevocationService>().RevokeUserAsync("carol");
        var freshCookie = CookieFrom(await LoginAsync(browser, user: "carol"));

        Assert.Equal(HttpStatusCode.Unauthorized, (await GetWithCookieAsync(browser, "/me", oldCookie)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await GetWithCookieAsync(browser, "/me", freshCookie)).StatusCode);
    }

    [Fact]
    public async Task Externally_revoked_sid_is_rejected()
    {
        await using var app = await StartHostAsync();
        var browser = app.GetTestClient();
        var cookie = CookieFrom(await LoginAsync(browser, user: "carol", sid: "external-1"));
        Assert.Equal(HttpStatusCode.OK, (await GetWithCookieAsync(browser, "/me", cookie)).StatusCode);

        await app.Services.GetRequiredService<SessionRevocationService>().RevokeSessionAsync("external-1");

        Assert.Equal(HttpStatusCode.Unauthorized, (await GetWithCookieAsync(browser, "/me", cookie)).StatusCode);
    }

    [Fact]
    public async Task App_validate_principal_rejection_wins()
    {
        await using var app = await StartHostAsync(o =>
        {
            o.Events.OnValidatePrincipal = context =>
            {
                context.RejectPrincipal();
                return Task.CompletedTask;
            };
        });
        var browser = app.GetTestClient();
        var time = app.Services.GetRequiredService<FakeTimeProvider>();
        var registry = app.Services.GetRequiredService<ISessionRegistry>();
        var cookie = CookieFrom(await LoginAsync(browser, user: "carol"));
        var before = Assert.Single(await registry.ListByUserAsync("carol"));

        time.Advance(TimeSpan.FromMinutes(2));
        var response = await GetWithCookieAsync(browser, "/me", cookie);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var after = await registry.GetAsync(before.SessionId);
        Assert.NotNull(after);
        Assert.Equal(before.LastSeen, after.LastSeen);
    }

    [Fact]
    public async Task Second_cookie_scheme_is_hooked_too()
    {
        await using var app = await StartHostAsync(addAdminScheme: true);
        var browser = app.GetTestClient();

        var cookie = CookieFrom(await LoginAsync(browser, user: "carol", scheme: AdminScheme));

        var response = await GetWithCookieAsync(browser, "/admin/me", cookie);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var sid = await response.Content.ReadAsStringAsync();
        Assert.False(string.IsNullOrEmpty(sid));
        Assert.Equal("carol", (await app.Services.GetRequiredService<ISessionRegistry>().GetAsync(sid))!.UserId);
    }

    /// <summary>
    /// Builds a minimal cookie host with its own fake clock. The optional callback configures the default cookie scheme
    /// (for example its events); the redirect to login is answered with 401 so that rejections are observable directly.
    /// </summary>
    private static async Task<WebApplication> StartHostAsync(Action<CookieAuthenticationOptions>? configureCookie = null, bool addAdminScheme = false)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();

        var time = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 8, 0, 0, TimeSpan.Zero));
        builder.Services.AddSingleton(time);
        builder.Services.AddSingleton<TimeProvider>(time);

        var authentication = builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
            .AddCookie(o =>
            {
                o.Events.OnRedirectToLogin = RedirectToLoginAs401;
                configureCookie?.Invoke(o);
            });
        if (addAdminScheme)
        {
            authentication.AddCookie(AdminScheme, o => o.Events.OnRedirectToLogin = RedirectToLoginAs401);
        }

        builder.Services.AddSessionRevocation();

        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();

        app.MapPost("/login", async (HttpContext http, string? user, string? sid, string? scheme) =>
        {
            var claims = new List<Claim>();
            if (user is not null)
            {
                claims.Add(new Claim(ClaimTypes.NameIdentifier, user));
            }

            if (sid is not null)
            {
                claims.Add(new Claim("sid", sid));
            }

            var authenticationScheme = scheme ?? CookieAuthenticationDefaults.AuthenticationScheme;
            var identity = new ClaimsIdentity(claims, authenticationScheme);
            await http.SignInAsync(authenticationScheme, new ClaimsPrincipal(identity));
            return Results.Ok();
        });

        app.MapGet("/me", (ClaimsPrincipal user) => Results.Text(user.FindFirst("sid")?.Value ?? string.Empty))
            .RequireAuthorization(p => p.RequireAuthenticatedUser());

        app.MapGet("/admin/me", (ClaimsPrincipal user) => Results.Text(user.FindFirst("sid")?.Value ?? string.Empty))
            .RequireAuthorization(p => p.AddAuthenticationSchemes(AdminScheme).RequireAuthenticatedUser());

        await app.StartAsync();
        return app;
    }

    private static Task RedirectToLoginAs401(RedirectContext<CookieAuthenticationOptions> context)
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return Task.CompletedTask;
    }

    private static Task<HttpResponseMessage> LoginAsync(HttpClient client, string? user = null, string? sid = null, string? userAgent = null, string? scheme = null)
    {
        var query = new List<string>();
        if (user is not null)
        {
            query.Add("user=" + Uri.EscapeDataString(user));
        }

        if (sid is not null)
        {
            query.Add("sid=" + Uri.EscapeDataString(sid));
        }

        if (scheme is not null)
        {
            query.Add("scheme=" + Uri.EscapeDataString(scheme));
        }

        var request = new HttpRequestMessage(HttpMethod.Post, "/login" + (query.Count == 0 ? string.Empty : "?" + string.Join("&", query)));
        if (userAgent is not null)
        {
            request.Headers.TryAddWithoutValidation("User-Agent", userAgent);
        }

        return client.SendAsync(request);
    }

    private static Task<HttpResponseMessage> GetWithCookieAsync(HttpClient client, string path, string cookie)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Cookie", cookie);
        return client.SendAsync(request);
    }

    private static async Task<string> SessionIdAsync(HttpClient client, string cookie)
    {
        var response = await GetWithCookieAsync(client, "/me", cookie);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var sid = await response.Content.ReadAsStringAsync();
        Assert.False(string.IsNullOrEmpty(sid));
        return sid;
    }

    /// <summary>Returns the <c>name=value</c> pair of the Set-Cookie header of a sign-in, ready to be sent back in a Cookie header.</summary>
    private static string CookieFrom(HttpResponseMessage login)
    {
        Assert.True(login.IsSuccessStatusCode);
        var setCookie = Assert.Single(login.Headers.GetValues("Set-Cookie"));
        return setCookie.Split(';', 2)[0];
    }
}
