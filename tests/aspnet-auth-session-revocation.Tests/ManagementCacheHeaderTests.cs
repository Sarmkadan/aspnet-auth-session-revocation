using System.Net;
using System.Net.Http.Json;

namespace AspNetAuthSessionRevocation.Tests;

public class ManagementCacheHeaderTests
{
    [Fact]
    public async Task List_sessions_is_no_store()
    {
        await using var app = new RevocationAppFactory();
        var alice = await app.LoginJwtAsync("alice");

        var response = await alice.GetAsync("/sessions");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task Revoke_returns_no_store_on_204()
    {
        await using var app = new RevocationAppFactory();
        var alice = await app.LoginJwtAsync("alice");
        var sessions = await alice.GetFromJsonAsync<List<SessionView>>("/sessions");
        var sid = Assert.Single(sessions!).SessionId;

        var response = await alice.DeleteAsync($"/sessions/{sid}");

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task Not_found_problem_is_no_store()
    {
        await using var app = new RevocationAppFactory();
        var alice = await app.LoginJwtAsync("alice");

        var response = await alice.DeleteAsync("/sessions/does-not-exist");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.True(response.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task Unauthorized_response_is_no_store()
    {
        await using var app = new RevocationAppFactory();
        var anonymous = app.CreateClient();

        var response = await anonymous.GetAsync("/sessions");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task Forbidden_admin_route_is_no_store()
    {
        await using var app = new RevocationAppFactory();
        var alice = await app.LoginJwtAsync("alice");

        var response = await alice.DeleteAsync("/sessions/users/bob");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task Other_endpoints_untouched()
    {
        await using var app = new RevocationAppFactory();
        var alice = await app.LoginJwtAsync("alice");

        var response = await alice.GetAsync("/me");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(response.Headers.CacheControl?.NoStore ?? false);
    }
}
