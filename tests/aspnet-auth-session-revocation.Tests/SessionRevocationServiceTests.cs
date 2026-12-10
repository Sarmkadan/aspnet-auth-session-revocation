using System.Security.Claims;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace AspNetAuthSessionRevocation.Tests;

public sealed class SessionRevocationServiceTests : IDisposable
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 5, 1, 9, 0, 0, TimeSpan.Zero));
    private readonly InMemorySessionStore _store = new();
    private readonly RecordingObserver _observer = new();
    private readonly SessionRevocationOptions _options = new();
    private readonly RevocationSnapshotProvider _snapshots;
    private readonly SessionRevocationService _service;

    public SessionRevocationServiceTests()
    {
        var options = Options.Create(_options);
        _snapshots = new RevocationSnapshotProvider(_store, _time, options);
        _service = new SessionRevocationService(_store, _store, _snapshots, [_observer, new ThrowingObserver()], _time, options, NullLogger<SessionRevocationService>.Instance);
    }

    [Fact]
    public async Task Fresh_session_is_valid()
    {
        var session = await _service.StartSessionAsync("alice", "curl");
        await _snapshots.RefreshAsync();

        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(Principal("alice", session.SessionId), _time.GetUtcNow()));
        Assert.False(string.IsNullOrWhiteSpace(session.SessionId));
    }

    [Fact]
    public async Task Revoked_session_is_rejected_and_audited()
    {
        var session = await _service.StartSessionAsync("alice", null);

        Assert.True(await _service.RevokeSessionAsync(session.SessionId, "alice", "lost-phone"));

        Assert.Equal(SessionCheckResult.SessionRevoked, await _service.CheckAsync(Principal("alice", session.SessionId)));
        var evt = Assert.Single(_observer.Events);
        Assert.Equal(RevocationKind.Session, evt.Kind);
        Assert.Equal("alice", evt.UserId);
        Assert.Equal("lost-phone", evt.Reason);
    }

    [Fact]
    public async Task Revoking_twice_emits_a_single_event()
    {
        var session = await _service.StartSessionAsync("alice", null);

        await _service.RevokeSessionAsync(session.SessionId);
        Assert.False(await _service.RevokeSessionAsync(session.SessionId));

        Assert.Single(_observer.Events);
    }

    [Fact]
    public async Task Revoke_user_rejects_older_credentials_but_allows_new_sign_in()
    {
        var old = await _service.StartSessionAsync("alice", null);
        var oldIssued = _time.GetUtcNow();
        _time.Advance(TimeSpan.FromMinutes(10));

        var count = await _service.RevokeUserAsync("alice", "admin", "password-change");
        var unregistered = Principal("alice", sid: null);

        Assert.Equal(1, count);
        Assert.Equal(SessionCheckResult.EpochRevoked, await _service.CheckAsync(Principal("alice", old.SessionId), oldIssued));
        Assert.Equal(SessionCheckResult.EpochRevoked, await _service.CheckAsync(unregistered, oldIssued));

        var fresh = await _service.StartSessionAsync("alice", null);
        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(Principal("alice", fresh.SessionId), _time.GetUtcNow()));
    }

    [Fact]
    public async Task Epoch_is_read_from_iat_claim_when_issue_time_not_passed()
    {
        var issued = _time.GetUtcNow();
        _time.Advance(TimeSpan.FromSeconds(5));
        await _service.RevokeUserAsync("alice");

        var principal = Principal("alice", null, new Claim("iat", issued.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)));

        Assert.Equal(SessionCheckResult.EpochRevoked, await _service.CheckAsync(principal));
    }

    [Fact]
    public async Task Credential_without_issue_time_is_rejected_once_user_has_epoch()
    {
        await _service.RevokeUserAsync("alice");

        Assert.Equal(SessionCheckResult.EpochRevoked, await _service.CheckAsync(Principal("alice", sid: null)));
    }

    [Fact]
    public async Task Credential_without_issue_time_is_valid_when_user_has_no_epoch()
    {
        await _service.RevokeUserAsync("alice");

        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(Principal("bob", sid: null)));
    }

    [Fact]
    public async Task Stale_snapshot_also_rejects_credential_without_issue_time()
    {
        await _service.RevokeUserAsync("alice");
        _time.Advance(_options.MaxSnapshotStaleness + TimeSpan.FromSeconds(1));

        Assert.True(_snapshots.IsStale);
        Assert.Equal(SessionCheckResult.EpochRevoked, await _service.CheckAsync(Principal("alice", sid: null)));
    }

    [Fact]
    public async Task Revoke_all_except_keeps_current_session()
    {
        var current = await _service.StartSessionAsync("alice", "laptop");
        var other1 = await _service.StartSessionAsync("alice", "phone");
        var other2 = await _service.StartSessionAsync("alice", "tablet");
        var bob = await _service.StartSessionAsync("bob", null);

        var count = await _service.RevokeAllExceptAsync("alice", current.SessionId);

        Assert.Equal(2, count);
        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(Principal("alice", current.SessionId)));
        Assert.Equal(SessionCheckResult.SessionRevoked, await _service.CheckAsync(Principal("alice", other1.SessionId)));
        Assert.Equal(SessionCheckResult.SessionRevoked, await _service.CheckAsync(Principal("alice", other2.SessionId)));
        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(Principal("bob", bob.SessionId)));
        Assert.Equal(new[] { other1.SessionId, other2.SessionId }.Order(), _observer.Events.Single().SessionIds.Order());
    }

    [Fact]
    public async Task Revoke_all_except_with_no_other_sessions_publishes_nothing()
    {
        var session = await _service.StartSessionAsync("alice", null);

        var count = await _service.RevokeAllExceptAsync("alice", session.SessionId);

        Assert.Equal(0, count);
        Assert.Empty(_observer.Events);
    }

    [Fact]
    public async Task Revoke_all_except_with_no_other_sessions_does_not_reload_snapshot()
    {
        var session = await _service.StartSessionAsync("alice", null);
        var counting = new CountingStore(_store);
        var options = Options.Create(_options);
        using var snapshots = new RevocationSnapshotProvider(counting, _time, options);
        var service = new SessionRevocationService(_store, counting, snapshots, [_observer], _time, options, NullLogger<SessionRevocationService>.Instance);
        var before = counting.LoadStateCalls;

        await service.RevokeAllExceptAsync("alice", session.SessionId);
        await service.RevokeAllExceptAsync("alice", session.SessionId);

        Assert.Equal(before, counting.LoadStateCalls);
    }

    [Fact]
    public async Task Second_revoke_all_except_is_a_noop()
    {
        var current = await _service.StartSessionAsync("alice", null);
        await _service.StartSessionAsync("alice", null);
        await _service.StartSessionAsync("alice", null);

        Assert.Equal(2, await _service.RevokeAllExceptAsync("alice", current.SessionId));
        Assert.Equal(0, await _service.RevokeAllExceptAsync("alice", current.SessionId));

        Assert.Single(_observer.Events);
    }

    [Fact]
    public async Task Fresh_snapshot_hides_revocations_made_elsewhere_until_it_goes_stale()
    {
        var session = await _service.StartSessionAsync("alice", null);
        await _snapshots.RefreshAsync();
        await _store.RevokeSessionAsync(session.SessionId, _time.GetUtcNow());

        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(Principal("alice", session.SessionId)));

        _time.Advance(_options.MaxSnapshotStaleness + TimeSpan.FromSeconds(1));

        Assert.True(_snapshots.IsStale);
        Assert.Equal(SessionCheckResult.SessionRevoked, await _service.CheckAsync(Principal("alice", session.SessionId)));
    }

    [Fact]
    public async Task Missing_session_id_is_rejected_only_when_required()
    {
        await _snapshots.RefreshAsync();
        var principal = Principal("alice", sid: null);

        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(principal));
        _options.RequireSessionId = true;
        Assert.Equal(SessionCheckResult.MissingSessionId, await _service.CheckAsync(principal));
    }

    [Fact]
    public async Task Last_seen_is_throttled()
    {
        var session = await _service.StartSessionAsync("alice", null);
        await _snapshots.RefreshAsync();

        _time.Advance(TimeSpan.FromSeconds(10));
        await _service.CheckAsync(Principal("alice", session.SessionId));
        var firstSeen = (await _store.GetAsync(session.SessionId))!.LastSeen;
        _time.Advance(TimeSpan.FromSeconds(10));
        await _service.CheckAsync(Principal("alice", session.SessionId));
        var throttled = (await _store.GetAsync(session.SessionId))!.LastSeen;
        _time.Advance(_options.LastSeenUpdateInterval);
        await _service.CheckAsync(Principal("alice", session.SessionId));
        var updated = (await _store.GetAsync(session.SessionId))!.LastSeen;

        Assert.Equal(session.IssuedAt.AddSeconds(10), firstSeen);
        Assert.Equal(firstSeen, throttled);
        Assert.Equal(_time.GetUtcNow(), updated);
    }

    [Fact]
    public async Task Throttle_cache_drops_entries_older_than_the_interval()
    {
        await _snapshots.RefreshAsync();
        for (var i = 0; i < 50; i++)
        {
            var session = await _service.StartSessionAsync("alice", null);
            await _service.CheckAsync(Principal("alice", session.SessionId));
        }

        Assert.Equal(50, _service.TouchCacheCount);

        _time.Advance(_options.LastSeenUpdateInterval);
        for (var i = 0; i < 5; i++)
        {
            var session = await _service.StartSessionAsync("bob", null);
            await _service.CheckAsync(Principal("bob", session.SessionId));
        }

        Assert.Equal(5, _service.TouchCacheCount);
    }

    [Fact]
    public async Task Throttle_cache_keeps_entries_within_the_interval()
    {
        await _snapshots.RefreshAsync();
        var half = TimeSpan.FromTicks(_options.LastSeenUpdateInterval.Ticks / 2);
        var first = await _service.StartSessionAsync("alice", null);
        await _service.CheckAsync(Principal("alice", first.SessionId));

        _time.Advance(half);
        var second = await _service.StartSessionAsync("alice", null);
        await _service.CheckAsync(Principal("alice", second.SessionId));

        _time.Advance(half);
        var third = await _service.StartSessionAsync("alice", null);
        await _service.CheckAsync(Principal("alice", third.SessionId));

        Assert.Equal(2, _service.TouchCacheCount);
    }

    [Fact]
    public async Task Revocation_removes_throttle_entries()
    {
        await _snapshots.RefreshAsync();
        var sessions = new List<SessionInfo>();
        for (var i = 0; i < 10; i++)
        {
            var session = await _service.StartSessionAsync("alice", null);
            sessions.Add(session);
            await _service.CheckAsync(Principal("alice", session.SessionId));
        }

        var bob = await _service.StartSessionAsync("bob", null);
        await _service.CheckAsync(Principal("bob", bob.SessionId));
        Assert.Equal(11, _service.TouchCacheCount);

        await _service.RevokeSessionAsync(sessions[0].SessionId);
        Assert.Equal(10, _service.TouchCacheCount);

        await _service.RevokeAllExceptAsync("alice", sessions[1].SessionId);
        Assert.Equal(2, _service.TouchCacheCount);

        await _service.RevokeUserAsync("alice");
        Assert.Equal(1, _service.TouchCacheCount);
    }

    [Fact]
    public void Epoch_keeps_sub_second_precision()
    {
        var epoch = RevocationEpoch.At("alice", new DateTimeOffset(2026, 1, 1, 0, 0, 7, 900, TimeSpan.Zero));

        Assert.Equal(new DateTimeOffset(2026, 1, 1, 0, 0, 7, 900, TimeSpan.Zero), epoch.NotBefore);
        Assert.False(epoch.Rejects(epoch.NotBefore));
        Assert.True(epoch.Rejects(epoch.NotBefore.AddTicks(-1)));
    }

    [Fact]
    public async Task Cookie_issued_200ms_before_revocation_in_the_same_second_is_rejected()
    {
        _time.Advance(TimeSpan.FromMilliseconds(300));
        var issuedUtc = _time.GetUtcNow();
        _time.Advance(TimeSpan.FromMilliseconds(200));
        await _service.RevokeUserAsync("alice");

        Assert.Equal(SessionCheckResult.EpochRevoked, await _service.CheckAsync(Principal("alice", null), issuedUtc));
    }

    [Fact]
    public async Task Cookie_issued_200ms_after_revocation_in_the_same_second_is_valid()
    {
        _time.Advance(TimeSpan.FromMilliseconds(500));
        await _service.RevokeUserAsync("alice");
        _time.Advance(TimeSpan.FromMilliseconds(200));
        var fresh = await _service.StartSessionAsync("alice", null);

        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(Principal("alice", fresh.SessionId), _time.GetUtcNow()));
    }

    [Fact]
    public async Task Cookie_issued_exactly_at_revocation_is_valid()
    {
        _time.Advance(TimeSpan.FromMilliseconds(500));
        await _service.RevokeUserAsync("alice");

        Assert.Equal(SessionCheckResult.Valid, await _service.CheckAsync(Principal("alice", null), _time.GetUtcNow()));
    }

    [Fact]
    public async Task Token_without_sid_issued_200ms_before_revocation_in_the_same_second_is_rejected()
    {
        // Minted at .300 (iat 09:00:00), revoked at .500.
        _time.Advance(TimeSpan.FromMilliseconds(500));
        await _service.RevokeUserAsync("alice");

        var iat = new DateTimeOffset(2026, 5, 1, 9, 0, 0, TimeSpan.Zero);
        Assert.Equal(SessionCheckResult.EpochRevoked, await _service.CheckJwtAsync(Principal("alice", null), iat));
    }

    [Fact]
    public async Task Token_with_sid_issued_before_revocation_in_the_same_second_is_rejected()
    {
        _time.Advance(TimeSpan.FromMilliseconds(300));
        var early = await _service.StartSessionAsync("alice", null);
        _time.Advance(TimeSpan.FromMilliseconds(200));
        await _service.RevokeUserAsync("alice");

        var iat = new DateTimeOffset(2026, 5, 1, 9, 0, 0, TimeSpan.Zero);
        Assert.Equal(SessionCheckResult.EpochRevoked, await _service.CheckJwtAsync(Principal("alice", early.SessionId), iat));
    }

    [Fact]
    public async Task Fresh_sign_in_200ms_after_revocation_in_the_same_second_is_valid()
    {
        _time.Advance(TimeSpan.FromMilliseconds(500));
        await _service.RevokeUserAsync("alice");
        _time.Advance(TimeSpan.FromMilliseconds(200));
        var fresh = await _service.StartSessionAsync("alice", null);

        var iat = new DateTimeOffset(2026, 5, 1, 9, 0, 0, TimeSpan.Zero);
        Assert.Equal(SessionCheckResult.Valid, await _service.CheckJwtAsync(Principal("alice", fresh.SessionId), iat));
    }

    [Fact]
    public async Task Token_from_an_earlier_second_is_rejected_and_from_a_later_second_is_valid()
    {
        _time.Advance(TimeSpan.FromMilliseconds(500));
        await _service.RevokeUserAsync("alice");

        Assert.Equal(SessionCheckResult.EpochRevoked, await _service.CheckJwtAsync(Principal("alice", null), new DateTimeOffset(2026, 5, 1, 8, 59, 59, TimeSpan.Zero)));
        Assert.Equal(SessionCheckResult.Valid, await _service.CheckJwtAsync(Principal("alice", null), new DateTimeOffset(2026, 5, 1, 9, 0, 1, TimeSpan.Zero)));
    }

    [Fact]
    public void Options_validation_rejects_staleness_below_refresh_interval()
    {
        var options = new SessionRevocationOptions { SnapshotRefreshInterval = TimeSpan.FromMinutes(1), MaxSnapshotStaleness = TimeSpan.FromSeconds(10) };

        Assert.Throws<InvalidOperationException>(options.Validate);
    }

    public void Dispose() => _snapshots.Dispose();

    private static ClaimsPrincipal Principal(string user, string? sid, params Claim[] extra)
    {
        var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, user) };
        if (sid is not null)
        {
            claims.Add(new Claim("sid", sid));
        }

        claims.AddRange(extra);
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

    private sealed class ThrowingObserver : IRevocationObserver
    {
        public Task OnRevokedAsync(RevocationEvent revocation, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("audit sink down");
    }
}
