using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace AspNetAuthSessionRevocation.Tests;

public sealed class RevocationCancellationTests
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 5, 1, 9, 0, 0, TimeSpan.Zero));

    [Fact]
    public async Task Observer_is_notified_when_caller_token_is_cancelled_after_persist()
    {
        using var cts = new CancellationTokenSource();
        var inner = new InMemorySessionStore();
        var store = new CancelAfterRevokeStore(inner, cts);
        var options = Options.Create(new SessionRevocationOptions());
        var snapshots = new RevocationSnapshotProvider(store, _time, options);
        var observer = new RecordingObserver();
        var service = new SessionRevocationService(inner, store, snapshots, [observer], _time, options, NullLogger<SessionRevocationService>.Instance);
        var session = await service.StartSessionAsync("alice", null);

        Assert.True(await service.RevokeSessionAsync(session.SessionId, "alice", "lost", cts.Token));

        var evt = Assert.Single(observer.Events);
        Assert.Equal(RevocationKind.Session, evt.Kind);
        Assert.Equal("alice", evt.UserId);
        Assert.Equal(1, snapshots.Current.RevokedSessionCount);
    }

    [Fact]
    public async Task Token_cancelled_before_persist_still_throws_and_persists_nothing()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var inner = new InMemorySessionStore();
        var store = new CancelAfterRevokeStore(inner, null);
        var options = Options.Create(new SessionRevocationOptions());
        var snapshots = new RevocationSnapshotProvider(store, _time, options);
        var observer = new RecordingObserver();
        var service = new SessionRevocationService(inner, store, snapshots, [observer], _time, options, NullLogger<SessionRevocationService>.Instance);
        var session = await service.StartSessionAsync("alice", null);

        await Assert.ThrowsAsync<OperationCanceledException>(() => service.RevokeSessionAsync(session.SessionId, "alice", "lost", cts.Token));

        Assert.False(await inner.IsSessionRevokedAsync(session.SessionId));
        Assert.Empty(observer.Events);
    }

    [Fact]
    public async Task Hung_observer_does_not_block_other_observers()
    {
        var inner = new InMemorySessionStore();
        var store = new CancelAfterRevokeStore(inner, null);
        var options = Options.Create(new SessionRevocationOptions());
        var snapshots = new RevocationSnapshotProvider(store, _time, options);
        var hung = new HangingObserver();
        var observer = new RecordingObserver();
        var service = new SessionRevocationService(inner, store, snapshots, [hung, observer], _time, options, NullLogger<SessionRevocationService>.Instance);
        var session = await service.StartSessionAsync("alice", null);

        var call = service.RevokeSessionAsync(session.SessionId, "alice", "lost");
        await hung.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        _time.Advance(TimeSpan.FromSeconds(11));

        Assert.True(await call.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Single(observer.Events);
    }

    /// <summary>
    /// Test-only store decorator: checks the token first like a real store would, persists through the inner store,
    /// and then cancels <paramref name="cancelAfterRevoke"/> so the caller's token dies after the write.
    /// </summary>
    private sealed class CancelAfterRevokeStore(IRevocationStore inner, CancellationTokenSource? cancelAfterRevoke) : IRevocationStore
    {
        public async Task<bool> RevokeSessionAsync(string sessionId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var changed = await inner.RevokeSessionAsync(sessionId, revokedAt, cancellationToken).ConfigureAwait(false);
            cancelAfterRevoke?.Cancel();
            return changed;
        }

        public Task<bool> IsSessionRevokedAsync(string sessionId, CancellationToken cancellationToken = default) =>
            inner.IsSessionRevokedAsync(sessionId, cancellationToken);

        public Task SetEpochAsync(RevocationEpoch epoch, CancellationToken cancellationToken = default) =>
            inner.SetEpochAsync(epoch, cancellationToken);

        public Task<RevocationEpoch?> GetEpochAsync(string userId, CancellationToken cancellationToken = default) =>
            inner.GetEpochAsync(userId, cancellationToken);

        public Task<RevocationState> LoadStateAsync(CancellationToken cancellationToken = default) =>
            inner.LoadStateAsync(cancellationToken);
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

    private sealed class HangingObserver : IRevocationObserver
    {
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task OnRevokedAsync(RevocationEvent revocation, CancellationToken cancellationToken = default)
        {
            Entered.TrySetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken);
        }
    }
}
