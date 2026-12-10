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
    public void Invalid_false_positive_rate_is_rejected(double rate)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new BloomFilter(10, rate));
    }
}
