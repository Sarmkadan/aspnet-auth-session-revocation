namespace AspNetAuthSessionRevocation.Tests;

public class BloomFilterTests
{
    [Fact]
    public void Added_items_are_always_reported()
    {
        var filter = new BloomFilter(1000, 0.01);
        var items = Enumerable.Range(0, 1000).Select(i => $"sid-{i}").ToList();
        items.ForEach(filter.Add);

        Assert.All(items, i => Assert.True(filter.MightContain(i)));
    }

    [Fact]
    public void Empty_filter_contains_nothing()
    {
        var filter = new BloomFilter(0, 0.01);

        Assert.False(filter.MightContain("anything"));
        Assert.False(filter.MightContain(string.Empty));
    }

    [Fact]
    public void False_positive_rate_stays_near_target()
    {
        var filter = new BloomFilter(5000, 0.01);
        for (var i = 0; i < 5000; i++)
        {
            filter.Add($"revoked-{i}");
        }

        var falsePositives = Enumerable.Range(0, 20000).Count(i => filter.MightContain($"active-{i}"));

        Assert.True(falsePositives < 20000 * 0.03, $"false positives: {falsePositives}");
    }

    [Theory]
    [InlineData(0.0)]
    [InlineData(1.0)]
    [InlineData(-0.5)]
    [InlineData(double.NaN)]
    public void Invalid_false_positive_rate_is_rejected(double rate)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new BloomFilter(10, rate));
    }

    [Fact]
    public void Snapshot_build_rejects_nan_rate()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            RevocationSnapshot.Build(new RevocationState([], []), DateTimeOffset.UnixEpoch, double.NaN));
    }

    [Fact]
    public void Negative_expected_items_is_rejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new BloomFilter(-1, 0.01));
    }

    [Theory]
    [InlineData(1000, 0.01, 9586, 7)]
    [InlineData(0, 0.01, 64, 16)]
    [InlineData(1, 0.5, 64, 16)]
    [InlineData(100000, 0.001, 1437759, 10)]
    public void Sizing_matches_the_standard_formulas(int expectedItems, double rate, int bitCount, int hashCount)
    {
        var filter = new BloomFilter(expectedItems, rate);

        Assert.Equal(bitCount, filter.BitCount);
        Assert.Equal(hashCount, filter.HashCount);
    }

    [Fact]
    public void Null_item_is_rejected()
    {
        var filter = new BloomFilter(10, 0.01);

        Assert.Throws<ArgumentNullException>(() => filter.Add(null!));
        Assert.Throws<ArgumentNullException>(() => filter.MightContain(null!));
    }

    [Fact]
    public void Unicode_and_empty_items_round_trip()
    {
        var items = new[] { string.Empty, "Привет", "日本語", "\U0001F600", new string('a', 100000) };
        var filter = new BloomFilter(items.Length, 0.01);
        items.ToList().ForEach(filter.Add);

        Assert.All(items, i => Assert.True(filter.MightContain(i)));
    }

    [Fact]
    public void Filter_is_deterministic_across_instances()
    {
        var first = new BloomFilter(500, 0.01);
        var second = new BloomFilter(500, 0.01);
        for (var i = 0; i < 500; i++)
        {
            first.Add($"sid-{i}");
            second.Add($"sid-{i}");
        }

        for (var i = 0; i < 5000; i++)
        {
            var probe = $"probe-{i}";
            Assert.Equal(first.MightContain(probe), second.MightContain(probe));
        }
    }

    [Fact]
    public void No_false_negatives_for_random_strings()
    {
        var random = new Random(7);
        for (var round = 0; round < 20; round++)
        {
            var items = Enumerable.Range(0, 1000)
                .Select(_ => RandomBmpString(random, random.Next(0, 65)))
                .ToList();
            var filter = new BloomFilter(items.Count, 0.01);
            items.ForEach(filter.Add);

            Assert.All(items, i => Assert.True(filter.MightContain(i)));
        }
    }

    // Draws from U+0000..U+FFFF, skipping the surrogate range U+D800..U+DFFF.
    private static string RandomBmpString(Random random, int length)
    {
        var chars = new char[length];
        for (var i = 0; i < length; i++)
        {
            var c = random.Next(0, 0x10000 - 0x800);
            chars[i] = (char)(c < 0xD800 ? c : c + 0x800);
        }

        return new string(chars);
    }
}
