using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AspNetAuthSessionRevocation.Tests;

public sealed class SqliteRegistrationTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    private readonly string _path = Path.Combine(Path.GetTempPath(), $"revocation-reg-{Guid.NewGuid():N}.db");
    private readonly string _otherPath = Path.Combine(Path.GetTempPath(), $"revocation-reg-{Guid.NewGuid():N}.db");

    private string ConnectionString => $"Data Source={_path};Pooling=False";
    private string OtherConnectionString => $"Data Source={_otherPath};Pooling=False";

    [Fact]
    public void Sqlite_store_backs_both_interfaces()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSessionRevocation();
        services.AddSqliteSessionStore(ConnectionString);

        using var provider = services.BuildServiceProvider();

        var registry = provider.GetRequiredService<ISessionRegistry>();
        var revocations = provider.GetRequiredService<IRevocationStore>();
        var store = provider.GetRequiredService<SqliteSessionStore>();

        Assert.Same(store, registry);
        Assert.Same(store, revocations);
    }

    [Fact]
    public void Order_of_registration_does_not_matter()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSqliteSessionStore(ConnectionString);
        services.AddSessionRevocation();

        using var provider = services.BuildServiceProvider();

        Assert.IsType<SqliteSessionStore>(provider.GetRequiredService<ISessionRegistry>());
        Assert.IsType<SqliteSessionStore>(provider.GetRequiredService<IRevocationStore>());
    }

    [Fact]
    public async Task Second_call_replaces_the_first()
    {
        var services = new ServiceCollection();
        services.AddSqliteSessionStore(ConnectionString);
        services.AddSqliteSessionStore(OtherConnectionString);

        using var provider = services.BuildServiceProvider();

        Assert.Single(provider.GetServices<SqliteSessionStore>());

        var revocations = provider.GetRequiredService<IRevocationStore>();
        await provider.GetRequiredService<ISessionRegistry>()
            .RegisterAsync(new SessionInfo("s1", "alice", null, T0, T0));
        await revocations.RevokeSessionAsync("s1", T0.AddMinutes(1));

        using var other = new SqliteSessionStore(OtherConnectionString);
        Assert.True(await other.IsSessionRevokedAsync("s1"));

        using var first = new SqliteSessionStore(ConnectionString);
        Assert.False(await first.IsSessionRevokedAsync("s1"));
    }

    [Fact]
    public async Task Container_disposes_the_store()
    {
        var services = new ServiceCollection();
        services.AddSqliteSessionStore(ConnectionString);

        var provider = services.BuildServiceProvider();
        var store = provider.GetRequiredService<SqliteSessionStore>();

        provider.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => store.GetAsync("x"));
    }

    [Fact]
    public async Task Factory_overload_reads_connection_string_from_services()
    {
        var services = new ServiceCollection();
        services.AddSingleton(new ConnectionStringHolder(ConnectionString));
        services.AddSqliteSessionStore(sp => sp.GetRequiredService<ConnectionStringHolder>().Value);

        using var provider = services.BuildServiceProvider();

        var store = provider.GetRequiredService<SqliteSessionStore>();
        Assert.Same(store, provider.GetRequiredService<ISessionRegistry>());
        Assert.Same(store, provider.GetRequiredService<IRevocationStore>());

        await provider.GetRequiredService<ISessionRegistry>()
            .RegisterAsync(new SessionInfo("s1", "alice", null, T0, T0));
        using var reopened = new SqliteSessionStore(ConnectionString);
        Assert.NotNull(await reopened.GetAsync("s1"));
    }

    [Fact]
    public void Blank_connection_string_throws_at_registration()
    {
        var services = new ServiceCollection();

        Assert.Throws<ArgumentException>(() => services.AddSqliteSessionStore(" "));
    }

    public void Dispose()
    {
        DeleteIfExists(_path);
        DeleteIfExists(_otherPath);
    }

    private static void DeleteIfExists(string path)
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }

    private sealed record ConnectionStringHolder(string Value);
}
