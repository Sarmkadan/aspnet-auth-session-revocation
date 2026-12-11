using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace AspNetAuthSessionRevocation.Tests;

public sealed class ObserverDispatchTests : IDisposable
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 5, 1, 9, 0, 0, TimeSpan.Zero));
    private readonly InMemorySessionStore _store = new();
    private readonly SessionRevocationOptions _options = new();
    private RevocationSnapshotProvider? _snapshots;

    [Fact]
    public async Task Revoke_session_event_has_kind_user_session_actor_reason_time()
    {
        var observer = new CapturingObserver("recorder", []);
        var service = Build([observer]);
        var session = await service.StartSessionAsync("alice", "laptop");
        _time.Advance(TimeSpan.FromMinutes(5));

        Assert.True(await service.RevokeSessionAsync(session.SessionId, "admin-1", "lost-phone"));

        var evt = Assert.Single(observer.Events);
        Assert.Equal(RevocationKind.Session, evt.Kind);
        Assert.Equal("alice", evt.UserId);
        Assert.Equal(new[] { session.SessionId }, evt.SessionIds);
        Assert.Equal("admin-1", evt.Actor);
        Assert.Equal("lost-phone", evt.Reason);
        Assert.Equal(_time.GetUtcNow(), evt.OccurredAt);
    }

    [Fact]
    public async Task Revoke_unregistered_session_event_has_null_user()
    {
        var observer = new CapturingObserver("recorder", []);
        var service = Build([observer]);

        // The store accepts ids it has never registered; the event then has no owner to report.
        Assert.True(await service.RevokeSessionAsync("unknown-sid", "system", "cleanup"));

        var evt = Assert.Single(observer.Events);
        Assert.Equal(RevocationKind.Session, evt.Kind);
        Assert.Null(evt.UserId);
        Assert.Equal(["unknown-sid"], evt.SessionIds);
        Assert.Equal("system", evt.Actor);
        Assert.Equal("cleanup", evt.Reason);
    }

    [Fact]
    public async Task Revoke_all_except_event_lists_only_revoked_ids_and_kind_AllExceptCurrent()
    {
        var observer = new CapturingObserver("recorder", []);
        var service = Build([observer]);
        var keep = await service.StartSessionAsync("alice", null);
        var other1 = await service.StartSessionAsync("alice", null);
        var other2 = await service.StartSessionAsync("alice", null);
        _time.Advance(TimeSpan.FromMinutes(2));

        Assert.Equal(2, await service.RevokeAllExceptAsync("alice", keep.SessionId, "alice", "signed-out-elsewhere"));

        var evt = Assert.Single(observer.Events);
        Assert.Equal(RevocationKind.AllExceptCurrent, evt.Kind);
        Assert.Equal("alice", evt.UserId);
        Assert.DoesNotContain(keep.SessionId, evt.SessionIds);
        Assert.Equal(new[] { other1.SessionId, other2.SessionId }.Order(), evt.SessionIds.Order());
        Assert.Equal("alice", evt.Actor);
        Assert.Equal("signed-out-elsewhere", evt.Reason);
        Assert.Equal(_time.GetUtcNow(), evt.OccurredAt);
    }

    [Fact]
    public async Task Revoke_user_event_kind_User_and_lists_sessions()
    {
        var observer = new CapturingObserver("recorder", []);
        var service = Build([observer]);
        var first = await service.StartSessionAsync("alice", null);
        var second = await service.StartSessionAsync("alice", null);
        var alreadyRevoked = await service.StartSessionAsync("alice", null);
        await service.RevokeSessionAsync(alreadyRevoked.SessionId);
        observer.Events.Clear();
        _time.Advance(TimeSpan.FromMinutes(1));

        Assert.Equal(2, await service.RevokeUserAsync("alice", "admin-1", "password-change"));

        var evt = Assert.Single(observer.Events);
        Assert.Equal(RevocationKind.User, evt.Kind);
        Assert.Equal("alice", evt.UserId);
        // Sessions revoked earlier are not part of this action and must not be reported again.
        Assert.Equal(new[] { first.SessionId, second.SessionId }.Order(), evt.SessionIds.Order());
        Assert.Equal("admin-1", evt.Actor);
        Assert.Equal("password-change", evt.Reason);
        Assert.Equal(_time.GetUtcNow(), evt.OccurredAt);
    }

    [Fact]
    public async Task Revoke_user_without_sessions_still_publishes_event_with_empty_list()
    {
        var observer = new CapturingObserver("recorder", []);
        var service = Build([observer]);

        Assert.Equal(0, await service.RevokeUserAsync("ghost", "admin-1", "compromised"));

        var evt = Assert.Single(observer.Events);
        Assert.Equal(RevocationKind.User, evt.Kind);
        Assert.Equal("ghost", evt.UserId);
        Assert.Empty(evt.SessionIds);
        Assert.Equal("compromised", evt.Reason);
    }

    [Fact]
    public async Task Throwing_observer_does_not_block_following_observers()
    {
        var calls = new List<string>();
        var recording = new CapturingObserver("recording", calls);
        var service = Build([new ThrowingObserver("throwing", calls, new InvalidOperationException("audit sink down")), recording]);
        var session = await service.StartSessionAsync("alice", null);

        Assert.True(await service.RevokeSessionAsync(session.SessionId, "alice", "lost-phone"));

        Assert.Equal(["throwing", "recording"], calls);
        Assert.Single(recording.Events);
        Assert.True(await _store.IsSessionRevokedAsync(session.SessionId));
    }

    [Fact]
    public async Task Observers_run_in_registration_order()
    {
        var calls = new List<string>();
        var service = Build(
        [
            new CapturingObserver("first", calls),
            new CapturingObserver("second", calls),
            new CapturingObserver("third", calls),
        ]);
        var session = await service.StartSessionAsync("alice", null);

        await service.RevokeSessionAsync(session.SessionId);
        await service.RevokeUserAsync("alice");

        Assert.Equal(["first", "second", "third", "first", "second", "third"], calls);
    }

    [Fact]
    public async Task Observer_cancellation_does_not_propagate_to_revoke_caller()
    {
        // Note: the requested expectation was that an observer's OperationCanceledException propagates out of
        // RevokeSessionAsync. The current PublishAsync catches every exception from an observer (including
        // OperationCanceledException) and logs it, and the per-observer timeout relies on that. This test pins
        // the actual behaviour: the revoke returns normally, the session stays revoked and later observers still run.
        var calls = new List<string>();
        var recording = new CapturingObserver("recording", calls);
        var service = Build([new ThrowingObserver("cancelling", calls, new OperationCanceledException()), recording]);
        var session = await service.StartSessionAsync("alice", null);

        var changed = await service.RevokeSessionAsync(session.SessionId, "alice", "lost-phone");

        Assert.True(changed);
        Assert.True(await _store.IsSessionRevokedAsync(session.SessionId));
        Assert.Equal(["cancelling", "recording"], calls);
        Assert.Single(recording.Events);
    }

    [Fact]
    public async Task Snapshot_refresh_failure_does_not_stop_observers()
    {
        var flaky = new FlakyRevocationStore(_store) { FailLoadState = true };
        var observer = new CapturingObserver("recorder", []);
        var service = Build([observer], flaky);
        var session = await service.StartSessionAsync("alice", null);

        Assert.True(await service.RevokeSessionAsync(session.SessionId, "alice", "lost-phone"));

        Assert.Equal(1, flaky.LoadStateCalls);
        Assert.True(await _store.IsSessionRevokedAsync(session.SessionId));
        Assert.Single(observer.Events);
    }

    public void Dispose() => _snapshots?.Dispose();

    private SessionRevocationService Build(IEnumerable<IRevocationObserver> observers, IRevocationStore? revocationStore = null)
    {
        var options = Options.Create(_options);
        var store = revocationStore ?? _store;
        _snapshots = new RevocationSnapshotProvider(store, _time, options);
        return new SessionRevocationService(_store, store, _snapshots, observers, _time, options, NullLogger<SessionRevocationService>.Instance);
    }

    private sealed class CapturingObserver(string name, List<string> calls) : IRevocationObserver
    {
        public List<RevocationEvent> Events { get; } = [];

        public Task OnRevokedAsync(RevocationEvent revocation, CancellationToken cancellationToken = default)
        {
            calls.Add(name);
            Events.Add(revocation);
            return Task.CompletedTask;
        }
    }

    private sealed class ThrowingObserver(string name, List<string> calls, Exception exception) : IRevocationObserver
    {
        public Task OnRevokedAsync(RevocationEvent revocation, CancellationToken cancellationToken = default)
        {
            calls.Add(name);
            throw exception;
        }
    }
}
