using System.Security.Claims;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace AspNetAuthSessionRevocation.Tests;

public sealed class LastSeenFailureTests : IDisposable
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 5, 1, 9, 0, 0, TimeSpan.Zero));
    private readonly InMemorySessionStore _store = new();
    private readonly ThrowingTouchRegistry _registry;
    private readonly SessionRevocationOptions _options = new();
    private readonly RevocationSnapshotProvider _snapshots;
    private readonly SessionRevocationService _service;

    public LastSeenFailureTests()
    {
        _registry = new ThrowingTouchRegistry(_store);
        var options = Options.Create(_options);
        _snapshots = new RevocationSnapshotProvider(_store, _time, options);
        _service = new SessionRevocationService(_registry, _store, _snapshots, [], _time, options, NullLogger<SessionRevocationService>.Instance);
    }

    public void Dispose() => _snapshots.Dispose();

    [Fact]
    public async Task Touch_failure_does_not_fail_the_check()
    {
        var session = await _service.StartSessionAsync("alice", null);
        await _snapshots.RefreshAsync();
        _time.Advance(TimeSpan.FromSeconds(10));

        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(Principal("alice", session.SessionId), _time.GetUtcNow()));
        Assert.Equal(1, _registry.TouchCalls);
    }

    [Fact]
    public async Task Failing_touch_is_throttled()
    {
        var session = await _service.StartSessionAsync("alice", null);
        await _snapshots.RefreshAsync();
        var principal = Principal("alice", session.SessionId);
        var issued = _time.GetUtcNow();

        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(principal, issued));
        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(principal, issued));
        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(principal, issued));
        Assert.Equal(1, _registry.TouchCalls);

        _time.Advance(_options.LastSeenUpdateInterval);

        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(principal, issued));
        Assert.Equal(2, _registry.TouchCalls);
    }

    [Fact]
    public async Task Cancellation_during_touch_propagates()
    {
        var session = await _service.StartSessionAsync("alice", null);
        await _snapshots.RefreshAsync();
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            _service.CheckAsync(Principal("alice", session.SessionId), _time.GetUtcNow(), cts.Token));
    }

    [Fact]
    public async Task Revoked_session_is_still_rejected_with_failing_registry()
    {
        var session = await _service.StartSessionAsync("alice", null);
        Assert.True(await _service.RevokeSessionAsync(session.SessionId, "alice", "lost-phone"));

        Assert.Equal(SessionCheckResult.SessionRevoked, await _service.CheckAsync(Principal("alice", session.SessionId)));
    }

    private static ClaimsPrincipal Principal(string user, string? sid)
    {
        var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, user) };
        if (sid is not null)
        {
            claims.Add(new Claim("sid", sid));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, "test"));
    }

    /// <summary>
    /// Test-only registry decorator: every <see cref="TouchAsync"/> call is counted and then fails like a
    /// locked database would. All other operations pass through to the inner store.
    /// </summary>
    private sealed class ThrowingTouchRegistry(ISessionRegistry inner) : ISessionRegistry
    {
        public int TouchCalls { get; private set; }

        public Task RegisterAsync(SessionInfo session, CancellationToken cancellationToken = default) =>
            inner.RegisterAsync(session, cancellationToken);

        public Task<SessionInfo?> GetAsync(string sessionId, CancellationToken cancellationToken = default) =>
            inner.GetAsync(sessionId, cancellationToken);

        public Task<IReadOnlyList<SessionInfo>> ListByUserAsync(string userId, bool includeRevoked = false, CancellationToken cancellationToken = default) =>
            inner.ListByUserAsync(userId, includeRevoked, cancellationToken);

        public Task TouchAsync(string sessionId, DateTimeOffset seenAt, CancellationToken cancellationToken = default)
        {
            TouchCalls++;
            cancellationToken.ThrowIfCancellationRequested();
            throw new InvalidOperationException("db locked");
        }
    }
}
