using Microsoft.Data.Sqlite;

namespace AspNetAuthSessionRevocation.Tests;

public abstract class SessionStoreContractTests
{
    private static readonly DateTimeOffset T0 = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    protected abstract (ISessionRegistry Registry, IRevocationStore Store) CreateStore();

    [Fact]
    public async Task Registered_session_can_be_read_back()
    {
        var (registry, _) = CreateStore();
        await registry.RegisterAsync(new SessionInfo("s1", "alice", "Firefox", T0, T0));

        var session = await registry.GetAsync("s1");

        Assert.NotNull(session);
        Assert.Equal("alice", session.UserId);
        Assert.Equal("Firefox", session.Device);
        Assert.Equal(T0, session.IssuedAt);
        Assert.False(session.IsRevoked);
        Assert.Null(await registry.GetAsync("missing"));
    }

    [Fact]
    public async Task Register_same_id_for_same_user_updates_device()
    {
        var (registry, _) = CreateStore();
        await registry.RegisterAsync(new SessionInfo("s1", "alice", "Firefox", T0, T0));

        await registry.RegisterAsync(new SessionInfo("s1", "alice", "Chrome", T0.AddMinutes(1), T0.AddMinutes(1)));

        var session = await registry.GetAsync("s1");
        Assert.Equal("alice", session!.UserId);
        Assert.Equal("Chrome", session.Device);
    }

    [Fact]
    public async Task Register_same_id_for_other_user_throws_and_keeps_owner()
    {
        var (registry, _) = CreateStore();
        await registry.RegisterAsync(new SessionInfo("s1", "alice", null, T0, T0));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            registry.RegisterAsync(new SessionInfo("s1", "mallory", null, T0, T0)));

        Assert.Equal("alice", (await registry.GetAsync("s1"))!.UserId);
        Assert.Empty(await registry.ListByUserAsync("mallory"));
    }

    [Fact]
    public async Task List_by_user_is_newest_first_and_hides_revoked_by_default()
    {
        var (registry, store) = CreateStore();
        await registry.RegisterAsync(new SessionInfo("old", "alice", null, T0, T0));
        await registry.RegisterAsync(new SessionInfo("new", "alice", null, T0.AddMinutes(5), T0.AddMinutes(5)));
        await registry.RegisterAsync(new SessionInfo("gone", "alice", null, T0.AddMinutes(1), T0.AddMinutes(1)));
        await registry.RegisterAsync(new SessionInfo("bob1", "bob", null, T0, T0));
        await store.RevokeSessionAsync("gone", T0.AddMinutes(2));

        var active = await registry.ListByUserAsync("alice");
        var all = await registry.ListByUserAsync("alice", includeRevoked: true);

        Assert.Equal(["new", "old"], active.Select(s => s.SessionId));
        Assert.Equal(3, all.Count);
        Assert.Equal(T0.AddMinutes(2), all.Single(s => s.SessionId == "gone").RevokedAt);
    }

    [Fact]
    public async Task Revoke_is_idempotent_and_reports_first_revocation_only()
    {
        var (_, store) = CreateStore();

        Assert.True(await store.RevokeSessionAsync("s1", T0));
        Assert.False(await store.RevokeSessionAsync("s1", T0.AddSeconds(1)));
        Assert.True(await store.IsSessionRevokedAsync("s1"));
        Assert.False(await store.IsSessionRevokedAsync("s2"));
    }

    [Fact]
    public async Task Epoch_never_moves_backwards()
    {
        var (_, store) = CreateStore();
        await store.SetEpochAsync(new RevocationEpoch("alice", T0.AddHours(1)));
        await store.SetEpochAsync(new RevocationEpoch("alice", T0));

        var epoch = await store.GetEpochAsync("alice");

        Assert.Equal(T0.AddHours(1), epoch!.NotBefore);
        Assert.Null(await store.GetEpochAsync("bob"));
    }

    [Fact]
    public async Task Touch_only_moves_last_seen_forward()
    {
        var (registry, _) = CreateStore();
        await registry.RegisterAsync(new SessionInfo("s1", "alice", null, T0, T0));

        await registry.TouchAsync("s1", T0.AddMinutes(10));
        await registry.TouchAsync("s1", T0.AddMinutes(3));
        await registry.TouchAsync("unknown", T0.AddMinutes(10));

        Assert.Equal(T0.AddMinutes(10), (await registry.GetAsync("s1"))!.LastSeen);
    }

    [Fact]
    public async Task Load_state_returns_all_revocations_and_epochs()
    {
        var (_, store) = CreateStore();
        await store.RevokeSessionAsync("a", T0);
        await store.RevokeSessionAsync("b", T0);
        await store.SetEpochAsync(new RevocationEpoch("alice", T0));

        var state = await store.LoadStateAsync();

        Assert.Equal(["a", "b"], state.RevokedSessionIds.Order());
        Assert.Equal("alice", Assert.Single(state.Epochs).UserId);
    }

    [Fact]
    public async Task Revoking_unregistered_session_is_still_honoured()
    {
        var (registry, store) = CreateStore();

        await store.RevokeSessionAsync("foreign", T0);

        Assert.True(await store.IsSessionRevokedAsync("foreign"));
        Assert.Null(await registry.GetAsync("foreign"));
    }

    public static TheoryData<string> OpaqueIdentifiers => new()
    {
        "'; DROP TABLE sessions;--",
        "100%_match",
        "a b\tc",
        "Ünïcödé-Пользователь-用户",
        "\U0001F600\U0001F680",
        new string('x', 4000),
        "user@example.com",
    };

    [Theory]
    [MemberData(nameof(OpaqueIdentifiers))]
    public async Task Identifiers_round_trip_exactly(string id)
    {
        var (registry, store) = CreateStore();
        await registry.RegisterAsync(new SessionInfo("control", "other", null, T0, T0));
        await registry.RegisterAsync(new SessionInfo(id, id, "device", T0, T0));

        var session = await registry.GetAsync(id);
        Assert.NotNull(session);
        Assert.Equal(id, session.SessionId);
        Assert.Equal(id, session.UserId);

        var listed = await registry.ListByUserAsync(id);
        Assert.Equal(id, Assert.Single(listed).SessionId);

        Assert.True(await store.RevokeSessionAsync(id, T0.AddMinutes(1)));
        Assert.False(await store.RevokeSessionAsync(id, T0.AddMinutes(2)));
        Assert.True(await store.IsSessionRevokedAsync(id));

        await store.SetEpochAsync(new RevocationEpoch(id, T0.AddHours(1)));
        Assert.Equal(T0.AddHours(1), (await store.GetEpochAsync(id))!.NotBefore);

        var state = await store.LoadStateAsync();
        Assert.Contains(id, state.RevokedSessionIds);

        var control = await registry.GetAsync("control");
        Assert.NotNull(control);
        Assert.Equal("other", control.UserId);
        Assert.False(control.IsRevoked);
        Assert.False(await store.IsSessionRevokedAsync("control"));
    }

    [Fact]
    public async Task User_and_session_ids_are_case_sensitive()
    {
        var (registry, store) = CreateStore();
        await registry.RegisterAsync(new SessionInfo("s1", "alice", null, T0, T0));
        await registry.RegisterAsync(new SessionInfo("S2", "Alice", null, T0, T0));
        await store.SetEpochAsync(new RevocationEpoch("alice", T0.AddHours(1)));

        Assert.Equal("s1", Assert.Single(await registry.ListByUserAsync("alice")).SessionId);
        Assert.Equal("S2", Assert.Single(await registry.ListByUserAsync("Alice")).SessionId);
        Assert.Null(await store.GetEpochAsync("Alice"));

        Assert.True(await store.RevokeSessionAsync("s1", T0));
        Assert.True(await store.IsSessionRevokedAsync("s1"));
        Assert.False(await store.IsSessionRevokedAsync("S1"));
        Assert.Null(await registry.GetAsync("S1"));
    }

    [Fact]
    public async Task Like_wildcards_are_not_patterns()
    {
        var (registry, _) = CreateStore();
        await registry.RegisterAsync(new SessionInfo("pct", "a%", null, T0, T0));
        await registry.RegisterAsync(new SessionInfo("ab", "ab", null, T0, T0));

        Assert.Equal("ab", Assert.Single(await registry.ListByUserAsync("ab")).SessionId);
        Assert.Equal("pct", Assert.Single(await registry.ListByUserAsync("a%")).SessionId);
        Assert.Empty(await registry.ListByUserAsync("a_"));
    }

    [Fact]
    public async Task Register_twice_keeps_the_original_owner_row()
    {
        var (registry, _) = CreateStore();
        await registry.RegisterAsync(new SessionInfo("s1", "alice", "Firefox", T0, T0));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            registry.RegisterAsync(new SessionInfo("s1", "bob", "Chrome", T0.AddMinutes(1), T0.AddMinutes(1))));

        var session = await registry.GetAsync("s1");
        Assert.Equal("alice", session!.UserId);
        Assert.Equal("Firefox", session.Device);
        Assert.Equal(T0, session.IssuedAt);
        Assert.Equal("s1", Assert.Single(await registry.ListByUserAsync("alice")).SessionId);
        Assert.Empty(await registry.ListByUserAsync("bob"));
    }

    [Fact]
    public async Task Null_and_empty_device_are_distinct()
    {
        var (registry, _) = CreateStore();
        await registry.RegisterAsync(new SessionInfo("null-device", "alice", null, T0, T0));
        await registry.RegisterAsync(new SessionInfo("empty-device", "alice", "", T0, T0));

        Assert.Null((await registry.GetAsync("null-device"))!.Device);
        Assert.Equal("", (await registry.GetAsync("empty-device"))!.Device);
    }

    [Fact]
    public async Task Timestamps_with_offsets_compare_as_instants()
    {
        var (registry, _) = CreateStore();
        var withOffset = new DateTimeOffset(2026, 3, 1, 14, 0, 0, TimeSpan.FromHours(2));
        await registry.RegisterAsync(new SessionInfo("s1", "alice", null, withOffset, withOffset));

        var session = await registry.GetAsync("s1");

        Assert.Equal(T0, session!.IssuedAt);
        Assert.Equal(T0, session.LastSeen);
    }

    [Fact]
    public async Task Timestamps_before_1970_round_trip()
    {
        var (registry, _) = CreateStore();
        var early = new DateTimeOffset(1960, 1, 1, 0, 0, 0, TimeSpan.Zero);
        await registry.RegisterAsync(new SessionInfo("s1", "alice", null, early, early));

        Assert.Equal(early, (await registry.GetAsync("s1"))!.IssuedAt);
    }

    [Fact]
    public async Task Revoke_rejects_empty_id()
    {
        var (_, store) = CreateStore();

        await Assert.ThrowsAsync<ArgumentException>(() => store.RevokeSessionAsync("", T0));
    }

    [Fact]
    public async Task Epoch_for_many_users_is_isolated()
    {
        var (_, store) = CreateStore();
        for (var i = 0; i < 200; i++)
        {
            await store.SetEpochAsync(new RevocationEpoch($"user-{i}", T0.AddSeconds(i)));
        }

        for (var i = 0; i < 200; i++)
        {
            Assert.Equal(T0.AddSeconds(i), (await store.GetEpochAsync($"user-{i}"))!.NotBefore);
        }

        Assert.Equal(200, (await store.LoadStateAsync()).Epochs.Count);
    }
}

public class InMemorySessionStoreTests : SessionStoreContractTests
{
    protected override (ISessionRegistry Registry, IRevocationStore Store) CreateStore()
    {
        var store = new InMemorySessionStore();
        return (store, store);
    }
}

public sealed class SqliteSessionStoreTests : SessionStoreContractTests, IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"revocation-{Guid.NewGuid():N}.db");

    private string ConnectionString => $"Data Source={_path};Pooling=False";

    protected override (ISessionRegistry Registry, IRevocationStore Store) CreateStore()
    {
        var store = new SqliteSessionStore(ConnectionString);
        return (store, store);
    }

    [Fact]
    public async Task State_survives_a_new_store_instance()
    {
        using (var first = new SqliteSessionStore(ConnectionString))
        {
            await first.RegisterAsync(new SessionInfo("s1", "alice", null, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch));
            await first.RevokeSessionAsync("s1", DateTimeOffset.UnixEpoch.AddDays(1));
            await first.SetEpochAsync(new RevocationEpoch("alice", DateTimeOffset.UnixEpoch.AddDays(1)));
        }

        using var second = new SqliteSessionStore(ConnectionString);

        Assert.True(await second.IsSessionRevokedAsync("s1"));
        Assert.True((await second.GetAsync("s1"))!.IsRevoked);
        Assert.NotNull(await second.GetEpochAsync("alice"));
    }

    [Fact]
    public async Task Database_uses_wal_journal()
    {
        using var store = new SqliteSessionStore(ConnectionString);
        await store.LoadStateAsync();

        await using var raw = new SqliteConnection(ConnectionString);
        await raw.OpenAsync();
        await using var cmd = raw.CreateCommand();
        cmd.CommandText = "PRAGMA journal_mode;";

        Assert.Equal("wal", (string?)await cmd.ExecuteScalarAsync());
    }

    [Fact]
    public async Task Two_store_instances_can_write_concurrently_without_busy_errors()
    {
        using var first = new SqliteSessionStore(ConnectionString);
        using var second = new SqliteSessionStore(ConnectionString);
        var stores = new[] { first, second };

        var tasks = Enumerable.Range(0, 8).Select(task => Task.Run(async () =>
        {
            var store = stores[task % 2];
            for (var i = 0; i < 200; i++)
            {
                var sid = $"t{task}-s{i}";
                var at = DateTimeOffset.UnixEpoch.AddSeconds(i + 1);
                await store.RegisterAsync(new SessionInfo(sid, $"user{task}", null, at, at));
                await store.TouchAsync(sid, at.AddSeconds(1));
                await store.RevokeSessionAsync(sid, at);
                await store.LoadStateAsync();
            }
        }));
        await Task.WhenAll(tasks);

        using var third = new SqliteSessionStore(ConnectionString);
        var state = await third.LoadStateAsync();

        var expected = Enumerable.Range(0, 8)
            .SelectMany(task => Enumerable.Range(0, 200).Select(i => $"t{task}-s{i}"))
            .Order();
        Assert.Equal(expected, state.RevokedSessionIds.Order());
    }

    [Fact]
    public async Task Memory_data_source_still_works()
    {
        using var store = new SqliteSessionStore("Data Source=:memory:");

        await store.RegisterAsync(new SessionInfo("s1", "alice", null, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch));
        await store.RevokeSessionAsync("s1", DateTimeOffset.UnixEpoch.AddMinutes(1));

        Assert.True((await store.GetAsync("s1"))!.IsRevoked);
    }

    [Fact]
    public async Task Sub_millisecond_precision_is_truncated_to_milliseconds()
    {
        var at = new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);
        using var store = new SqliteSessionStore(ConnectionString);

        await store.RegisterAsync(new SessionInfo("s1", "alice", null, at.AddTicks(5), at.AddTicks(5)));

        var session = await store.GetAsync("s1");
        Assert.Equal(at, session!.IssuedAt);
        Assert.Equal(at, session.LastSeen);
    }

    [Fact]
    public async Task Cancelled_token_is_honoured()
    {
        using var store = new SqliteSessionStore(ConnectionString);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var at = new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            store.RegisterAsync(new SessionInfo("s1", "alice", null, at, at), cts.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.LoadStateAsync(cts.Token));
    }

    [Fact]
    public async Task Database_path_with_spaces_and_unicode_works()
    {
        var at = new DateTimeOffset(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);
        var path = Path.Combine(Path.GetTempPath(), $"rev ocation-ü-{Guid.NewGuid():N}.db");
        try
        {
            var connectionString = $"Data Source={path};Pooling=False";
            using (var first = new SqliteSessionStore(connectionString))
            {
                await first.RegisterAsync(new SessionInfo("s1", "alice", null, at, at));
                await first.RevokeSessionAsync("s1", at);
            }

            using var second = new SqliteSessionStore(connectionString);
            Assert.True(File.Exists(path));
            Assert.True(await second.IsSessionRevokedAsync("s1"));
        }
        finally
        {
            foreach (var file in new[] { path, path + "-wal", path + "-shm" })
            {
                if (File.Exists(file))
                {
                    File.Delete(file);
                }
            }
        }
    }

    public void Dispose()
    {
        foreach (var path in new[] { _path, _path + "-wal", _path + "-shm" })
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
    }
}
