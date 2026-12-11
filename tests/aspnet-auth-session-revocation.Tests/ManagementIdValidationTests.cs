using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;

namespace AspNetAuthSessionRevocation.Tests;

public class ManagementIdValidationTests
{
    [Fact]
    public async Task Admin_revoke_rejects_oversized_user_id()
    {
        await using var app = new RevocationAppFactory();
        var admin = await app.LoginJwtAsync("root", role: "session-admin");
        var oversized = new string('a', 300);

        var response = await admin.DeleteAsync($"/sessions/users/{oversized}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var problem = await response.Content.ReadFromJsonAsync<ProblemDetails>();
        Assert.Equal("Invalid user id", problem!.Title);
        Assert.Null(await app.Services.GetRequiredService<IRevocationStore>().GetEpochAsync(oversized));
    }

    [Fact]
    public async Task Admin_revoke_rejects_control_characters()
    {
        await using var app = new RevocationAppFactory();
        var admin = await app.LoginJwtAsync("root", role: "session-admin");

        var response = await admin.DeleteAsync("/sessions/users/a%0Ab");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(await app.Services.GetRequiredService<IRevocationStore>().GetEpochAsync("a\nb"));
    }

    [Fact]
    public async Task Admin_revoke_accepts_256_characters()
    {
        await using var app = new RevocationAppFactory();
        var admin = await app.LoginJwtAsync("root", role: "session-admin");

        var response = await admin.DeleteAsync($"/sessions/users/{new string('a', 256)}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var result = await response.Content.ReadFromJsonAsync<RevokeResult>();
        Assert.Equal(0, result!.Revoked);
    }

    [Fact]
    public async Task Admin_revoke_of_normal_user_still_works()
    {
        await using var app = new RevocationAppFactory();
        var alice = await app.LoginJwtAsync("alice");
        var admin = await app.LoginJwtAsync("root", role: "session-admin");

        var response = await admin.DeleteAsync("/sessions/users/alice");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(1, (await response.Content.ReadFromJsonAsync<RevokeResult>())!.Revoked);
        Assert.Equal(HttpStatusCode.Unauthorized, (await alice.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Oversized_session_id_is_plain_404()
    {
        await using var app = new RevocationAppFactory();
        var alice = await app.LoginJwtAsync("alice");

        var response = await alice.DeleteAsync($"/sessions/{new string('b', 300)}");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var problem = await response.Content.ReadFromJsonAsync<ProblemDetails>();
        Assert.Equal("Session not found", problem!.Title);
    }
}
