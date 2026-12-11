using System.Diagnostics;
using System.Security.Claims;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace AspNetAuthSessionRevocation.Tests;

public sealed class StoreFailureTests : IDisposable
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 5, 1, 9, 0, 0, TimeSpan.Zero));
    private readonly InMemorySessionStore _inner = new();
    private readonly FlakyRevocationStore _store;
    private readonly SessionRevocationOptions _options = new() { SnapshotRefreshInterval = TimeSpan.FromSeconds(5) };
    private readonly RevocationSnapshotProvider _snapshots;
    private readonly SnapshotRefreshService _refresh;
    private readonly SessionRevocationService _service;

    public StoreFailureTests()
    {
        _store = new FlakyRevocationStore(_inner);
        var options = Options.Create(_options);
        _snapshots = new RevocationSnapshotProvider(_store, _time, options);
        _refresh = new SnapshotRefreshService(_snapshots, _time, options, NullLogger<SnapshotRefreshService>.Instance);
        _service = new SessionRevocationService(_inner, _store, _snapshots, [], _time, options, NullLogger<SessionRevocationService>.Instance);
    }

    public void Dispose()
    {
        _refresh.StopAsync(CancellationToken.None).GetAwaiter().GetResult();
        _refresh.Dispose();
        _snapshots.Dispose();
    }

    [Fact]
    public async Task Refresh_loop_keeps_running_after_a_failed_load_and_recovers_on_the_next_tick()
    {
        _store.FailLoadState = true;
        await _refresh.StartAsync(CancellationToken.None);
        Assert.True(await PollAsync(() => _store.LoadStateCalls == 1));
        Assert.True(_snapshots.IsStale);

        // The first tick fails too; the loop must still be alive to run the next one.
        _time.Advance(_options.SnapshotRefreshInterval);
        Assert.True(await PollAsync(() => _store.LoadStateCalls == 2));
        Assert.True(_snapshots.IsStale);

        _store.FailLoadState = false;
        _time.Advance(_options.SnapshotRefreshInterval);
        Assert.True(await PollAsync(() => !_snapshots.IsStale));
        Assert.Equal(3, _store.LoadStateCalls);
    }

    [Fact]
    public async Task Old_snapshot_is_used_until_max_staleness_then_the_check_reads_the_store()
    {
        var session = await _service.StartSessionAsync("alice", null);
        await _snapshots.RefreshAsync();
        var principal = Principal("alice", session.SessionId);

        // The revocation reaches the store only, as it would when refreshes fail: the snapshot does not know about it.
        await _inner.RevokeSessionAsync(session.SessionId, _time.GetUtcNow());
        _store.FailLoadState = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => _snapshots.RefreshAsync());

        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(principal));
        Assert.Equal(0, _store.IsSessionRevokedCalls);

        _time.Advance(_options.MaxSnapshotStaleness);
        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(principal));
        Assert.Equal(0, _store.IsSessionRevokedCalls);

        _time.Advance(TimeSpan.FromMilliseconds(1));
        Assert.Equal(SessionCheckResult.SessionRevoked, await _service.CheckAsync(principal));
        Assert.Equal(1, _store.IsSessionRevokedCalls);
    }

    [Fact]
    public async Task Stale_snapshot_with_failing_store_fails_closed()
    {
        var session = await _service.StartSessionAsync("alice", null);
        await _snapshots.RefreshAsync();
        _time.Advance(_options.MaxSnapshotStaleness + TimeSpan.FromMilliseconds(1));
        _store.FailIsSessionRevoked = true;

        Assert.Equal(SessionCheckResult.StoreUnavailable, await _service.CheckAsync(Principal("alice", session.SessionId)));
        Assert.Equal(1, _store.IsSessionRevokedCalls);
    }

    [Fact]
    public async Task Stale_snapshot_with_failing_store_is_accepted_when_fail_open_is_set()
    {
        var session = await _service.StartSessionAsync("alice", null);
        await _snapshots.RefreshAsync();
        _time.Advance(_options.MaxSnapshotStaleness + TimeSpan.FromMilliseconds(1));
        _store.FailIsSessionRevoked = true;
        var failOpen = new SessionRevocationService(_inner, _store, _snapshots, [], _time,
            Options.Create(new SessionRevocationOptions { FailOpen = true }), NullLogger<SessionRevocationService>.Instance);

        Assert.Equal(SessionCheckResult.Valid, await failOpen.CheckAsync(Principal("alice", session.SessionId)));
    }

    [Fact]
    public async Task Fail_open_does_not_bypass_the_session_id_requirement()
    {
        await _snapshots.RefreshAsync();
        _time.Advance(_options.MaxSnapshotStaleness + TimeSpan.FromMilliseconds(1));
        _store.FailLoadState = true;
        var failOpen = new SessionRevocationService(_inner, _store, _snapshots, [], _time,
            Options.Create(new SessionRevocationOptions { FailOpen = true, RequireSessionId = true }), NullLogger<SessionRevocationService>.Instance);

        Assert.Equal(SessionCheckResult.MissingSessionId, await failOpen.CheckAsync(Principal("alice", null)));
    }

    [Fact]
    public async Task Observer_is_still_notified_when_the_post_revocation_refresh_fails()
    {
        var observer = new RecordingObserver();
        var service = new SessionRevocationService(_inner, _store, _snapshots, [observer], _time,
            Options.Create(_options), NullLogger<SessionRevocationService>.Instance);
        var session = await service.StartSessionAsync("alice", null);
        _store.FailLoadState = true;

        Assert.True(await service.RevokeSessionAsync(session.SessionId, "alice", "lost-phone"));

        Assert.Equal(1, _store.LoadStateCalls);
        var evt = Assert.Single(observer.Events);
        Assert.Equal(RevocationKind.Session, evt.Kind);
        Assert.Equal("alice", evt.UserId);
        Assert.Equal(session.SessionId, Assert.Single(evt.SessionIds));
        Assert.True(await _inner.IsSessionRevokedAsync(session.SessionId));
        Assert.True(_snapshots.IsStale);
    }

    private static async Task<bool> PollAsync(Func<bool> condition)
    {
        var clock = Stopwatch.StartNew();
        while (!condition())
        {
            if (clock.Elapsed > TimeSpan.FromSeconds(2))
            {
                return false;
            }

            await Task.Delay(20);
        }

        return true;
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

    private sealed class RecordingObserver : IRevocationObserver
    {
        public List<RevocationEvent> Events { get; } = [];

        public Task OnRevokedAsync(RevocationEvent revocation, CancellationToken cancellationToken = default)
        {
            Events.Add(revocation);
            return Task.CompletedTask;
        }
    }
}
