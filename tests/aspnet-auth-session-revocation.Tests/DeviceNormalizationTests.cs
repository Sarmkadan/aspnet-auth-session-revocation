using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace AspNetAuthSessionRevocation.Tests;

public sealed class DeviceNormalizationTests : IDisposable
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 5, 1, 9, 0, 0, TimeSpan.Zero));
    private readonly List<RevocationSnapshotProvider> _snapshots = [];

    public void Dispose()
    {
        foreach (var snapshot in _snapshots)
        {
            snapshot.Dispose();
        }
    }

    private SessionRevocationService CreateService(ISessionRegistry registry, IRevocationStore store)
    {
        var options = Options.Create(new SessionRevocationOptions());
        var snapshots = new RevocationSnapshotProvider(store, _time, options);
        _snapshots.Add(snapshots);
        return new SessionRevocationService(registry, store, snapshots, [], _time, options, NullLogger<SessionRevocationService>.Instance);
    }

    private async Task<string?> DeviceFor(string? device)
    {
        var store = new InMemorySessionStore();
        var service = CreateService(store, store);
        return (await service.StartSessionAsync("alice", device)).Device;
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t\r\n")]
    public async Task Empty_or_blank_device_becomes_null(string device)
    {
        Assert.Null(await DeviceFor(device));
    }

    [Fact]
    public async Task Long_ascii_device_is_cut_to_256()
    {
        var device = await DeviceFor(new string('x', 300));

        Assert.NotNull(device);
        Assert.Equal(256, device.Length);
    }

    [Fact]
    public async Task Truncation_never_splits_a_surrogate_pair()
    {
        var device = await DeviceFor(new string('a', 255) + "\U0001F600");

        Assert.NotNull(device);
        Assert.Equal(255, device.Length);
        Assert.DoesNotContain(device, c => char.IsSurrogate(c));
    }

    [Fact]
    public async Task Emoji_that_fits_is_kept()
    {
        var device = await DeviceFor(new string('a', 254) + "\U0001F600");

        Assert.NotNull(device);
        Assert.Equal(256, device.Length);
        Assert.EndsWith("\U0001F600", device, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Control_characters_are_removed()
    {
        Assert.Equal("Firefox[31m", await DeviceFor("Fire\u0000fox\r\n\u001b[31m"));
    }

    [Fact]
    public async Task Normal_user_agent_is_unchanged()
    {
        Assert.Equal("Mozilla/5.0 (X11; Linux x86_64)", await DeviceFor("Mozilla/5.0 (X11; Linux x86_64)"));
    }

    [Fact]
    public async Task Sqlite_and_memory_store_agree()
    {
        var device = new string('a', 255) + "\U0001F600";

        using var sqlite = new SqliteSessionStore("Data Source=:memory:");
        var sqliteSession = await CreateService(sqlite, sqlite).StartSessionAsync("alice", device);

        var memory = new InMemorySessionStore();
        var memorySession = await CreateService(memory, memory).StartSessionAsync("alice", device);

        var fromSqlite = await sqlite.GetAsync(sqliteSession.SessionId);
        var fromMemory = await memory.GetAsync(memorySession.SessionId);

        Assert.NotNull(fromSqlite);
        Assert.NotNull(fromMemory);
        Assert.Equal(fromMemory.Device, fromSqlite.Device);
        Assert.Equal(sqliteSession.Device, fromSqlite.Device);
    }
}
