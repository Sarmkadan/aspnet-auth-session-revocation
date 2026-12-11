using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace AspNetAuthSessionRevocation.Tests;

public class CookieRenewalTests
{
    // The cookie handler's default ExpireTimeSpan is 14 days and sliding expiration re-issues the cookie once more
    // than half of that has elapsed, so 8 days is enough to trigger renewal.
    private static readonly TimeSpan RenewalAge = TimeSpan.FromDays(8);

    [Fact]
    public async Task Renewed_cookie_keeps_same_sid()
    {
        await using var app = new RevocationAppFactory();
        var browser = app.CreateClient();
        (await browser.PostAsync("/login/cookie?user=carol", null)).EnsureSuccessStatusCode();
        var sid = await browser.GetStringAsync("/cookie/me");
        Assert.False(string.IsNullOrEmpty(sid));

        app.Time.Advance(RenewalAge);
        var response = await browser.GetAsync("/cookie/me");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.TryGetValues("Set-Cookie", out _), "Expected the sliding cookie to be re-issued.");
        Assert.Equal(sid, await response.Content.ReadAsStringAsync());

        // The renewed cookie keeps its sid, so no second session is registered even if OnSigningIn runs on renewal.
        var sessions = await app.Services.GetRequiredService<ISessionRegistry>().ListByUserAsync("carol");
        Assert.Single(sessions);
    }

    [Fact]
    public async Task Revoked_session_rejected_after_renewal()
    {
        await using var app = new RevocationAppFactory();
        var browser = app.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        (await browser.PostAsync("/login/cookie?user=carol", null)).EnsureSuccessStatusCode();
        var sid = await browser.GetStringAsync("/cookie/me");

        app.Time.Advance(RenewalAge);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/cookie/me")).StatusCode);

        await app.Services.GetRequiredService<SessionRevocationService>().RevokeSessionAsync(sid);

        // Rejection is a redirect to the cookie LoginPath, not a 401: the default cookie challenge is not an API challenge.
        var response = await browser.GetAsync("/cookie/me");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
    }

    [Fact]
    public async Task Cookie_older_than_epoch_is_rejected_after_revoke_user()
    {
        await using var app = new RevocationAppFactory();
        var client = app.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false, AllowAutoRedirect = false });
        var login = await client.PostAsync("/login/cookie?user=carol", null);
        login.EnsureSuccessStatusCode();
        var oldCookie = Assert.Single(login.Headers.GetValues("Set-Cookie")).Split(';', 2)[0];
        Assert.Equal(HttpStatusCode.OK, (await GetWithCookieAsync(client, "/cookie/me", oldCookie)).StatusCode);

        app.Time.Advance(TimeSpan.FromSeconds(1));
        await app.Services.GetRequiredService<SessionRevocationService>().RevokeUserAsync("carol");

        var response = await GetWithCookieAsync(client, "/cookie/me", oldCookie);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
    }

    private static Task<HttpResponseMessage> GetWithCookieAsync(HttpClient client, string path, string cookie)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Cookie", cookie);
        return client.SendAsync(request);
    }
}
