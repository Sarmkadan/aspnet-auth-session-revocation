using System.Security.Claims;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace AspNetAuthSessionRevocation.Tests;

public sealed class ClaimResolutionTests : IDisposable
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 5, 1, 9, 0, 0, TimeSpan.Zero));
    private readonly InMemorySessionStore _store = new();
    private readonly SessionRevocationOptions _options = new();
    private readonly RevocationSnapshotProvider _snapshots;
    private readonly SessionRevocationService _service;

    public ClaimResolutionTests()
    {
        var options = Options.Create(_options);
        _snapshots = new RevocationSnapshotProvider(_store, _time, options);
        _service = new SessionRevocationService(_store, _store, _snapshots, [], _time, options, NullLogger<SessionRevocationService>.Instance);
    }

    [Theory]
    [InlineData("")]
    [InlineData("  ")]
    public async Task Blank_sid_is_missing_when_session_id_required(string sid)
    {
        _options.RequireSessionId = true;
        await _snapshots.RefreshAsync();

        var principal = Principal(new Claim(ClaimTypes.NameIdentifier, "alice"), new Claim("sid", sid));

        Assert.Equal(SessionCheckResult.MissingSessionId, await _service.CheckAsync(principal));
    }

    [Fact]
    public void Blank_configured_claim_falls_back()
    {
        var userPrincipal = Principal(new Claim(ClaimTypes.NameIdentifier, ""), new Claim("sub", "alice"));
        var sidPrincipal = Principal(new Claim("sid", " "), new Claim(ClaimTypes.Sid, "s1"));

        Assert.Equal("alice", _service.GetUserId(userPrincipal));
        Assert.Equal("s1", _service.GetSessionId(sidPrincipal));
    }

    [Fact]
    public void All_blank_returns_null()
    {
        var principal = Principal(
            new Claim(ClaimTypes.NameIdentifier, ""),
            new Claim("sub", "   "),
            new Claim("sid", ""),
            new Claim(ClaimTypes.Sid, " "));

        Assert.Null(_service.GetUserId(principal));
        Assert.Null(_service.GetSessionId(principal));
    }

    [Fact]
    public void Non_blank_value_is_returned_untrimmed()
    {
        var principal = Principal(new Claim("sid", " s1 "));

        Assert.Equal(" s1 ", _service.GetSessionId(principal));
    }

    [Fact]
    public void First_non_blank_claim_wins()
    {
        var principal = Principal(new Claim("sid", ""), new Claim("sid", "s2"), new Claim("sid", "s3"));

        Assert.Equal("s2", _service.GetSessionId(principal));
    }

    public void Dispose() => _snapshots.Dispose();

    private static ClaimsPrincipal Principal(params Claim[] claims)
        => new(new ClaimsIdentity(claims, "test"));
}
