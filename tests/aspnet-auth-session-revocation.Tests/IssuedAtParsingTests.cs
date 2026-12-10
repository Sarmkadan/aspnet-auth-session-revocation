using System.Globalization;
using System.Security.Claims;

namespace AspNetAuthSessionRevocation.Tests;

public class IssuedAtParsingTests
{
    private const string Epoch = "2026-06-01T08:00:00Z";
    private const string MaxRepresentable = "9999-12-31T23:59:59Z";

    [Theory]
    [InlineData("1780300800", Epoch)]
    [InlineData("1780300800.75", Epoch)]
    [InlineData("1.7803008E9", Epoch)]
    [InlineData(" 1780300800 ", Epoch)]
    [InlineData("253402300799", MaxRepresentable)]
    [InlineData("253402300800", null)]
    [InlineData("-62135596801", null)]
    [InlineData("99999999999999999999999999999999", null)]
    [InlineData("", null)]
    [InlineData("   ", null)]
    [InlineData("abc", null)]
    [InlineData("NaN", null)]
    [InlineData("Infinity", null)]
    [InlineData("1,5", null)]
    [InlineData("١٢٣", null)]
    [InlineData(null, null)]
    public void Iat_claim_is_parsed_or_ignored_without_throwing(string? iat, string? expectedUtc)
    {
        var claims = iat is null ? Array.Empty<Claim>() : new[] { new Claim("iat", iat) };
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims));

        var result = SessionRevocationService.ReadIssuedAt(principal);

        var expected = expectedUtc is null
            ? (DateTimeOffset?)null
            : DateTimeOffset.Parse(expectedUtc, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
        Assert.Equal(expected, result);
    }

    [Fact]
    public void Principal_without_iat_claim_yields_null()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", "user-1") }));

        Assert.Null(SessionRevocationService.ReadIssuedAt(principal));
    }

    [Fact]
    public void Random_iat_values_never_throw()
    {
        const string alphabet = "0123456789.-+eE, ١x";
        var random = new Random(12345);

        for (var i = 0; i < 10000; i++)
        {
            var length = random.Next(0, 25);
            var chars = new char[length];
            for (var j = 0; j < length; j++)
            {
                chars[j] = alphabet[random.Next(alphabet.Length)];
            }

            var iat = new string(chars);
            var principal = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("iat", iat) }));

            var result = SessionRevocationService.ReadIssuedAt(principal);
            if (result is { } issuedAt)
            {
                var seconds = issuedAt.ToUnixTimeSeconds();
                Assert.Equal(issuedAt, DateTimeOffset.FromUnixTimeSeconds(seconds));
            }
        }
    }
}
