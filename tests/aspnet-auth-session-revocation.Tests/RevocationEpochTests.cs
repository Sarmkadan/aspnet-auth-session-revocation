namespace AspNetAuthSessionRevocation.Tests;

public class RevocationEpochTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Rejects_is_strictly_less_than()
    {
        var epoch = new RevocationEpoch("alice", T0);

        Assert.False(epoch.Rejects(T0));
        Assert.True(epoch.Rejects(T0.AddTicks(-1)));
        Assert.True(epoch.Rejects(T0.AddSeconds(-1)));
        Assert.False(epoch.Rejects(T0.AddTicks(1)));
    }

    [Fact]
    public void At_preserves_ticks_and_does_not_truncate()
    {
        var input = T0.AddTicks(9_999_999);

        var epoch = RevocationEpoch.At("alice", input);

        Assert.Equal(input.Ticks, epoch.NotBefore.Ticks);
        Assert.True(epoch.Rejects(T0));
    }

    [Fact]
    public void At_normalises_offset_to_utc_instant()
    {
        var local = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.FromHours(2));

        var epoch = RevocationEpoch.At("alice", local);

        Assert.Equal(new DateTimeOffset(2026, 1, 1, 10, 0, 0, TimeSpan.Zero), epoch.NotBefore);
        Assert.Equal(TimeSpan.Zero, epoch.NotBefore.Offset);
    }

    [Fact]
    public void At_handles_pre_1970_instants()
    {
        var input = new DateTimeOffset(1969, 12, 31, 23, 59, 59, 500, TimeSpan.Zero);

        var epoch = RevocationEpoch.At("alice", input);

        Assert.True(epoch.NotBefore <= input);
        Assert.Equal(input, epoch.NotBefore);
    }

    [Fact]
    public void At_at_unix_epoch_is_epoch()
    {
        var epoch = RevocationEpoch.At("alice", DateTimeOffset.UnixEpoch);

        Assert.Equal(DateTimeOffset.UnixEpoch, epoch.NotBefore);
        Assert.Equal(0, epoch.NotBefore.ToUnixTimeSeconds());
        Assert.False(epoch.Rejects(DateTimeOffset.UnixEpoch));
        Assert.True(epoch.Rejects(DateTimeOffset.UnixEpoch.AddTicks(-1)));
    }

    [Fact]
    public void At_rejects_null_and_empty_user()
    {
        Assert.Throws<ArgumentNullException>(() => RevocationEpoch.At(null!, T0));
        Assert.Throws<ArgumentException>(() => RevocationEpoch.At("", T0));
    }

    [Fact]
    public void Rejects_is_consistent_with_second_precision_iat()
    {
        // Whole-second epoch: iat (whole seconds) and NotBefore then share the same sub-second part.
        var epoch = RevocationEpoch.At("alice", T0);
        var random = new Random(1000);

        for (var i = 0; i < 1000; i++)
        {
            var offset = random.Next(-86_400, 86_401);
            var iat = T0.AddSeconds(offset);

            if (offset < 0)
            {
                Assert.True(epoch.Rejects(iat), $"iat {iat:O} is in an earlier second and must be rejected");
            }
            else
            {
                Assert.False(epoch.Rejects(iat), $"iat {iat:O} is in the same or a later second and must be accepted");
            }
        }
    }
}
