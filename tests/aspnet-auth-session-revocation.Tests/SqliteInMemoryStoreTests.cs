namespace AspNetAuthSessionRevocation.Tests;

public sealed class SqliteInMemoryStoreTests
{
    private static readonly DateTimeOffset T0 = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData("Data Source=:memory:")]
    [InlineData("Data Source=:memory:;Pooling=False")]
    public async Task In_memory_store_works_across_operations(string connectionString)
    {
        using var store = new SqliteSessionStore(connectionString);

        await store.RegisterAsync(new SessionInfo("s1", "alice", null, T0, T0));
        await store.RevokeSessionAsync("s1", T0.AddMinutes(1));

        Assert.True((await store.GetAsync("s1"))!.IsRevoked);
        Assert.Equal(["s1"], (await store.LoadStateAsync()).RevokedSessionIds);
    }

    [Fact]
    public async Task In_memory_store_survives_parallel_use()
    {
        using var store = new SqliteSessionStore("Data Source=:memory:");

        var tasks = Enumerable.Range(0, 32).Select(i => Task.Run(async () =>
        {
            var sid = $"s{i}";
            await store.RegisterAsync(new SessionInfo(sid, "alice", null, T0, T0));
            return await store.GetAsync(sid);
        }));
        var found = await Task.WhenAll(tasks);

        Assert.All(found, session => Assert.NotNull(session));
        Assert.Equal(32, (await store.ListByUserAsync("alice")).Count);
    }

    [Fact]
    public async Task Two_in_memory_stores_are_isolated()
    {
        using var a = new SqliteSessionStore("Data Source=:memory:");
        using var b = new SqliteSessionStore("Data Source=:memory:");

        await a.RegisterAsync(new SessionInfo("s1", "alice", null, T0, T0));

        Assert.NotNull(await a.GetAsync("s1"));
        Assert.Null(await b.GetAsync("s1"));
    }

    [Fact]
    public async Task Mode_memory_without_shared_cache_is_also_handled()
    {
        using var store = new SqliteSessionStore("Data Source=x;Mode=Memory");

        await store.RegisterAsync(new SessionInfo("s1", "alice", null, T0, T0));

        Assert.NotNull(await store.GetAsync("s1"));
    }

    [Fact]
    public void Malformed_connection_string_fails_in_constructor()
    {
        Assert.Throws<ArgumentException>(() => new SqliteSessionStore("Data Source=a;NoSuchKeyword=1"));
    }
}
