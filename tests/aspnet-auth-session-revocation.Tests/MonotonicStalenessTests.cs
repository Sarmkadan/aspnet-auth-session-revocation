using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace AspNetAuthSessionRevocation.Tests;

public sealed class MonotonicStalenessTests : IDisposable
{
    private readonly FakeTimeProvider _fake = new(new DateTimeOffset(2026, 5, 1, 9, 0, 0, TimeSpan.Zero));
    private readonly WallClockStepTimeProvider _time;
    private readonly InMemorySessionStore _store = new();
    private readonly SessionRevocationOptions _options = new() { MaxSnapshotStaleness = TimeSpan.FromSeconds(30) };
    private readonly RevocationSnapshotProvider _snapshots;

    public MonotonicStalenessTests()
    {
        _time = new WallClockStepTimeProvider(_fake);
        _snapshots = new RevocationSnapshotProvider(_store, _time, Options.Create(_options));
    }

    [Fact]
    public async Task Wall_clock_moving_backwards_does_not_extend_trust()
    {
        await _snapshots.RefreshAsync();
        _fake.Advance(TimeSpan.FromSeconds(60));
        Assert.True(_snapshots.IsStale);

        _time.StepWallClock(TimeSpan.FromMinutes(-10));

        Assert.True(_snapshots.IsStale);
    }

    [Fact]
    public async Task Fresh_snapshot_is_not_stale()
    {
        await _snapshots.RefreshAsync();

        Assert.False(_snapshots.IsStale);
    }

    [Fact]
    public async Task Becomes_stale_after_max_staleness_by_elapsed_time()
    {
        await _snapshots.RefreshAsync();

        _fake.Advance(_options.MaxSnapshotStaleness);
        Assert.False(_snapshots.IsStale);

        _fake.Advance(TimeSpan.FromMilliseconds(1));
        Assert.True(_snapshots.IsStale);
    }

    [Fact]
    public void Never_refreshed_is_stale()
    {
        Assert.True(_snapshots.IsStale);
        Assert.Equal(RevocationSnapshot.Empty, _snapshots.Current);
    }

    public void Dispose() => _snapshots.Dispose();

    /// <summary>Wraps a fake clock and lets tests step only the wall clock, as an NTP correction does.</summary>
    private sealed class WallClockStepTimeProvider(FakeTimeProvider inner) : TimeProvider
    {
        private TimeSpan _wallOffset;

        public void StepWallClock(TimeSpan delta) => _wallOffset += delta;

        public override DateTimeOffset GetUtcNow() => inner.GetUtcNow() + _wallOffset;

        public override long GetTimestamp() => inner.GetTimestamp();

        public override long TimestampFrequency => inner.TimestampFrequency;
    }
}
