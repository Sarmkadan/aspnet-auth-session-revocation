using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace AspNetAuthSessionRevocation.Tests;

public class RevocationSnapshotTests
{
    private static readonly DateTimeOffset T0 = new(2026, 6, 1, 8, 0, 0, TimeSpan.Zero);

    // Token pool for random session ids: ASCII letters and digits, "-", "_", Cyrillic, CJK and a full surrogate pair.
    private const string AsciiIdChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    private static readonly string[] IdTokens =
        [.. AsciiIdChars.Select(c => c.ToString()), "Ж", "я", "漢", "😀"];

    private readonly FakeTimeProvider _time = new(T0);
    private readonly InMemorySessionStore _store = new();

    [Fact]
    public void Empty_snapshot_has_no_content()
    {
        var snapshot = RevocationSnapshot.Empty;

        Assert.Equal(0, snapshot.RevokedSessionCount);
        Assert.Equal(0, snapshot.EpochCount);
        Assert.Equal(DateTimeOffset.MinValue, snapshot.CreatedAt);
        Assert.False(snapshot.MightBeRevoked("x"));
        Assert.Null(snapshot.GetEpoch("x"));
    }

    [Fact]
    public void Build_reports_counts_and_created_at()
    {
        var state = new RevocationState(
            ["sid-1", "sid-2", "sid-3"],
            [new RevocationEpoch("alice", T0), new RevocationEpoch("bob", T0)]);

        var snapshot = RevocationSnapshot.Build(state, T0);

        Assert.Equal(3, snapshot.RevokedSessionCount);
        Assert.Equal(2, snapshot.EpochCount);
        Assert.Equal(T0, snapshot.CreatedAt);
    }

    [Fact]
    public void Build_keeps_latest_epoch_per_user_regardless_of_order()
    {
        var older = new RevocationEpoch("alice", T0);
        var newer = new RevocationEpoch("alice", T0 + TimeSpan.FromHours(1));

        var newerFirst = RevocationSnapshot.Build(new RevocationState([], [newer, older]), T0);
        var olderFirst = RevocationSnapshot.Build(new RevocationState([], [older, newer]), T0);

        Assert.Equal(T0 + TimeSpan.FromHours(1), newerFirst.GetEpoch("alice")!.NotBefore);
        Assert.Equal(T0 + TimeSpan.FromHours(1), olderFirst.GetEpoch("alice")!.NotBefore);
        Assert.Equal(1, newerFirst.EpochCount);
        Assert.Equal(1, olderFirst.EpochCount);
    }

    [Fact]
    public void User_ids_are_case_sensitive()
    {
        var snapshot = RevocationSnapshot.Build(new RevocationState([], [new RevocationEpoch("alice", T0)]), T0);

        Assert.NotNull(snapshot.GetEpoch("alice"));
        Assert.Null(snapshot.GetEpoch("Alice"));
    }

    [Fact]
    public void Build_rejects_null_state()
    {
        Assert.Throws<ArgumentNullException>(() => RevocationSnapshot.Build(null!, T0));
    }

    [Theory]
    [InlineData(0.0)]
    [InlineData(1.0)]
    [InlineData(-0.1)]
    public void Build_rejects_invalid_false_positive_rate(double rate)
    {
        var state = new RevocationState(["sid-1"], []);

        Assert.Throws<ArgumentOutOfRangeException>(() => RevocationSnapshot.Build(state, T0, rate));
    }

    [Fact]
    public void Every_revoked_id_might_be_revoked()
    {
        // Safety invariant: a revoked id must never be reported as definitely not revoked.
        // Each id is 1-40 tokens; a token may be a surrogate pair, so the UTF-16 length can be up to 80.
        var rng = new Random(20260601);

        for (var iteration = 0; iteration < 200; iteration++)
        {
            var ids = new HashSet<string>(StringComparer.Ordinal);
            var target = rng.Next(0, 501);
            while (ids.Count < target)
            {
                var tokenCount = rng.Next(1, 41);
                var id = string.Concat(Enumerable.Range(0, tokenCount).Select(_ => IdTokens[rng.Next(IdTokens.Length)]));
                ids.Add(id);
            }

            var snapshot = RevocationSnapshot.Build(new RevocationState([.. ids], []), T0);

            foreach (var id in ids)
            {
                Assert.True(snapshot.MightBeRevoked(id), $"iteration {iteration}: revoked id not found: {id}");
            }
        }
    }

    [Fact]
    public void False_positive_rate_is_near_target_for_session_shaped_ids()
    {
        var revoked = SessionShapedIds(new Random(1), 10000);
        var probes = SessionShapedIds(new Random(2), 20000);
        var snapshot = RevocationSnapshot.Build(new RevocationState(revoked, []), T0, 0.01);

        var hits = probes.Count(snapshot.MightBeRevoked);

        Assert.True(hits < probes.Count * 0.03, $"false positives: {hits}");
    }

    [Fact]
    public void Lower_rate_gives_fewer_false_positives()
    {
        var revoked = SessionShapedIds(new Random(1), 10000);
        var probes = SessionShapedIds(new Random(2), 20000);
        var state = new RevocationState(revoked, []);

        var loose = RevocationSnapshot.Build(state, T0, 0.05);
        var tight = RevocationSnapshot.Build(state, T0, 0.001);

        var looseHits = probes.Count(loose.MightBeRevoked);
        var tightHits = probes.Count(tight.MightBeRevoked);

        Assert.True(tightHits <= looseHits, $"tight: {tightHits}, loose: {looseHits}");
    }

    [Fact]
    public void Duplicate_ids_in_state_do_not_break_the_filter()
    {
        // RevokedSessionCount is the raw number of entries in the state, duplicates included; it is not a distinct count.
        var snapshot = RevocationSnapshot.Build(new RevocationState(["a", "a", "b"], []), T0);

        Assert.Equal(3, snapshot.RevokedSessionCount);
        Assert.True(snapshot.MightBeRevoked("a"));
        Assert.True(snapshot.MightBeRevoked("b"));
    }

    [Fact]
    public void Provider_is_stale_before_first_refresh()
    {
        var options = new SessionRevocationOptions { MaxSnapshotStaleness = TimeSpan.FromSeconds(30) };
        using var provider = new RevocationSnapshotProvider(_store, _time, Options.Create(options));

        Assert.True(provider.IsStale);
    }

    [Fact]
    public async Task Provider_is_fresh_after_refresh_and_stale_one_tick_past_the_limit()
    {
        var options = new SessionRevocationOptions { MaxSnapshotStaleness = TimeSpan.FromSeconds(30) };
        using var provider = new RevocationSnapshotProvider(_store, _time, Options.Create(options));
        await provider.RefreshAsync();

        _time.Advance(options.MaxSnapshotStaleness);
        Assert.False(provider.IsStale);

        _time.Advance(TimeSpan.FromMilliseconds(1));
        Assert.True(provider.IsStale);
    }

    [Fact]
    public async Task Refresh_stamps_snapshot_with_time_before_the_load()
    {
        var before = _time.GetUtcNow();
        var store = new AdvancingStore(_store, _time, TimeSpan.FromSeconds(2));
        using var provider = new RevocationSnapshotProvider(store, _time, Options.Create(new SessionRevocationOptions()));

        await provider.RefreshAsync();

        Assert.Equal(before, provider.Current.CreatedAt);
        Assert.Equal(before + TimeSpan.FromSeconds(2), _time.GetUtcNow());
    }

    [Fact]
    public async Task Refresh_replaces_current_and_returns_it()
    {
        using var provider = new RevocationSnapshotProvider(_store, _time, Options.Create(new SessionRevocationOptions()));

        var first = await provider.RefreshAsync();
        Assert.True(ReferenceEquals(first, provider.Current));

        var second = await provider.RefreshAsync();
        Assert.False(ReferenceEquals(first, second));
        Assert.True(ReferenceEquals(second, provider.Current));
    }

    private static List<string> SessionShapedIds(Random rng, int count)
    {
        var ids = new List<string>(count);
        for (var i = 0; i < count; i++)
        {
            var bytes = new byte[16];
            rng.NextBytes(bytes);
            ids.Add(Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_'));
        }

        return ids;
    }

    /// <summary>Forwards every call to an inner store and advances a fake clock during the state load.</summary>
    private sealed class AdvancingStore(IRevocationStore inner, FakeTimeProvider time, TimeSpan step) : IRevocationStore
    {
        public Task<bool> RevokeSessionAsync(string sessionId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default) =>
            inner.RevokeSessionAsync(sessionId, revokedAt, cancellationToken);

        public Task<bool> IsSessionRevokedAsync(string sessionId, CancellationToken cancellationToken = default) =>
            inner.IsSessionRevokedAsync(sessionId, cancellationToken);

        public Task SetEpochAsync(RevocationEpoch epoch, CancellationToken cancellationToken = default) =>
            inner.SetEpochAsync(epoch, cancellationToken);

        public Task<RevocationEpoch?> GetEpochAsync(string userId, CancellationToken cancellationToken = default) =>
            inner.GetEpochAsync(userId, cancellationToken);

        public Task<RevocationState> LoadStateAsync(CancellationToken cancellationToken = default)
        {
            time.Advance(step);
            return inner.LoadStateAsync(cancellationToken);
        }
    }
}
