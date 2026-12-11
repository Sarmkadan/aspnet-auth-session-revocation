using System.Text;

namespace AspNetAuthSessionRevocation;

/// <summary>
/// Immutable-after-build Bloom filter over strings. A negative answer is exact; a positive answer may be false.
/// </summary>
internal sealed class BloomFilter
{
    private const ulong FnvOffset = 14695981039346656037UL;
    private const ulong FnvPrime = 1099511628211UL;

    private readonly ulong[] _bits;

    public BloomFilter(int expectedItems, double falsePositiveRate)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(expectedItems);
        if (double.IsNaN(falsePositiveRate) || falsePositiveRate is <= 0 or >= 1)
        {
            throw new ArgumentOutOfRangeException(
                nameof(falsePositiveRate),
                falsePositiveRate,
                "The false positive rate must be in the open interval (0, 1).");
        }

        var n = Math.Max(1, expectedItems);
        var m = (long)Math.Ceiling(-n * Math.Log(falsePositiveRate) / (Math.Log(2) * Math.Log(2)));
        m = Math.Max(64, m);
        BitCount = (int)Math.Min(int.MaxValue - 63, m);
        HashCount = Math.Clamp((int)Math.Round((double)BitCount / n * Math.Log(2)), 1, 16);
        _bits = new ulong[(BitCount + 63) / 64];
    }

    public int BitCount { get; }

    public int HashCount { get; }

    public void Add(string item)
    {
        var (h1, h2) = Hash(item);
        for (var i = 0; i < HashCount; i++)
        {
            var bit = Index(h1, h2, i);
            _bits[bit >> 6] |= 1UL << (int)(bit & 63);
        }
    }

    public bool MightContain(string item)
    {
        var (h1, h2) = Hash(item);
        for (var i = 0; i < HashCount; i++)
        {
            var bit = Index(h1, h2, i);
            if ((_bits[bit >> 6] & (1UL << (int)(bit & 63))) == 0)
            {
                return false;
            }
        }

        return true;
    }

    private long Index(ulong h1, ulong h2, int i) => (long)((h1 + ((ulong)i * h2)) % (ulong)BitCount);

    private static (ulong H1, ulong H2) Hash(string item)
    {
        ArgumentNullException.ThrowIfNull(item);
        var h1 = FnvOffset;
        var h2 = FnvOffset ^ 0x9E3779B97F4A7C15UL;
        foreach (var b in Encoding.UTF8.GetBytes(item))
        {
            h1 = (h1 ^ b) * FnvPrime;
            h2 = (h2 ^ b) * 0x100000001B3UL;
            h2 ^= h2 >> 29;
        }

        return (h1, h2 | 1UL);
    }
}
