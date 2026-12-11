using System.Collections.Concurrent;
using System.Security.Claims;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AspNetAuthSessionRevocation.Tests;

public sealed class ConcurrencyTests : IDisposable
{
    private const int Racers = 16;
    private const int Rounds = 40;
    private const int SharedIds = 32;
    private const string User = "alice";
    private static readonly DateTimeOffset T0 = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    // Issued after every epoch the racers set, so only session revocation decides the outcome.
    private static readonly DateTimeOffset IssuedAt = T0.AddDays(1);

    private readonly string _path = Path.Combine(Path.GetTempPath(), $"revocation-race-{Guid.NewGuid():N}.db");

    [Fact]
    public async Task In_memory_store_survives_racers_and_concurrent_refresh()
    {
        var store = new InMemorySessionStore();

        await RunRaceAsync(store, store);
    }

    [Fact]
    public async Task Sqlite_store_survives_racers_and_concurrent_refresh()
    {
        using var store = new SqliteSessionStore($"Data Source={_path};Pooling=False");

        await RunRaceAsync(store, store);
    }

    private static async Task RunRaceAsync(ISessionRegistry registry, IRevocationStore store)
    {
        TimeProvider time = TimeProvider.System;
        var options = Options.Create(new SessionRevocationOptions());
        using var snapshots = new RevocationSnapshotProvider(store, time, options);
        var service = new SessionRevocationService(registry, store, snapshots, [], time, options, NullLogger<SessionRevocationService>.Instance);

        var winners = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);
        var ownRevoked = new ConcurrentBag<string>();

        using var stop = new CancellationTokenSource();
        var readers = Enumerable.Range(0, 2)
            .Select(_ => Task.Run(() => ReadLoopAsync(snapshots, service, stop.Token)))
            .ToArray();
        try
        {
            await Task.WhenAll(Enumerable.Range(0, Racers)
                .Select(task => Task.Run(() => RacerAsync(task, registry, store, winners, ownRevoked))));
        }
        finally
        {
            stop.Cancel();
            await Task.WhenAll(readers);
        }

        await snapshots.RefreshAsync();

        Assert.Equal(Racers * Rounds, (await registry.ListByUserAsync(User, includeRevoked: true)).Count);

        Assert.Equal(SharedIds, winners.Count);
        Assert.All(winners.Values, count => Assert.Equal(1, count));

        var revoked = ownRevoked.Concat(winners.Keys).ToArray();
        Assert.Equal(Racers * Rounds / 2 + SharedIds, revoked.Length);
        foreach (var sid in revoked)
        {
            Assert.Equal(SessionCheckResult.SessionRevoked, await service.CheckAsync(Principal(User, sid), IssuedAt));
        }

        Assert.Equal(T0.AddSeconds(Racers * Rounds - 1), (await store.GetEpochAsync(User))!.NotBefore);
    }

    private static async Task RacerAsync(
        int task,
        ISessionRegistry registry,
        IRevocationStore store,
        ConcurrentDictionary<string, int> winners,
        ConcurrentBag<string> ownRevoked)
    {
        for (var round = 0; round < Rounds; round++)
        {
            var sid = $"t{task}-s{round}";
            await registry.RegisterAsync(new SessionInfo(sid, User, null, T0, T0));
            if (round % 2 == 0)
            {
                Assert.True(await store.RevokeSessionAsync(sid, T0.AddSeconds(round)));
                ownRevoked.Add(sid);
            }

            // All racers target the same shared id in the same round, so revocations genuinely contend.
            var shared = $"shared-{round % SharedIds}";
            if (await store.RevokeSessionAsync(shared, T0.AddSeconds(round)))
            {
                winners.AddOrUpdate(shared, 1, (_, count) => count + 1);
            }

            await store.SetEpochAsync(new RevocationEpoch(User, T0.AddSeconds(task * Rounds + round)));
        }
    }

    private static async Task ReadLoopAsync(RevocationSnapshotProvider snapshots, SessionRevocationService service, CancellationToken stopSignal)
    {
        // The token only ends the loop; the calls themselves run to completion so no operation is cut short.
        do
        {
            await snapshots.RefreshAsync(CancellationToken.None);
            _ = await service.CheckAsync(Principal(User, "shared-0"), IssuedAt, CancellationToken.None);
            _ = await service.CheckAsync(Principal(User, "t0-s0"), IssuedAt, CancellationToken.None);
        }
        while (!stopSignal.IsCancellationRequested);
    }

    private static ClaimsPrincipal Principal(string userId, string sid) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, userId), new Claim(ClaimTypes.Sid, sid)], "test"));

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
