using System.Text;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AspNetAuthSessionRevocation.TestApp;

/// <summary>Locally signed test tokens.</summary>
public static class TestTokens
{
    /// <summary>Token issuer.</summary>
    public const string Issuer = "https://test.local";

    /// <summary>Token audience.</summary>
    public const string Audience = "session-revocation-tests";

    /// <summary>Symmetric signing key used only by the tests.</summary>
    public static SymmetricSecurityKey SigningKey { get; } =
        new(Encoding.UTF8.GetBytes("test-signing-key-for-session-revocation-0123456789"));

    /// <summary>Creates a signed JWT.</summary>
    /// <param name="user">The <c>sub</c> claim value. Null omits the claim.</param>
    /// <param name="sessionId">The session claim value. Null omits the claim.</param>
    /// <param name="issuedAt">The <c>iat</c>/<c>nbf</c> time.</param>
    /// <param name="role">The <c>role</c> claim value. Null omits the claim.</param>
    /// <param name="sessionClaimName">The claim type that carries <paramref name="sessionId"/>.</param>
    /// <param name="extraClaims">Additional claims merged after the defaults; keys replace defaults with the same name.</param>
    public static string Create(
        string? user,
        string? sessionId,
        DateTimeOffset issuedAt,
        string? role = null,
        string sessionClaimName = "sid",
        IReadOnlyDictionary<string, object>? extraClaims = null)
    {
        var claims = new Dictionary<string, object>();
        if (user is not null)
        {
            claims["sub"] = user;
        }

        if (sessionId is not null)
        {
            claims[sessionClaimName] = sessionId;
        }

        if (role is not null)
        {
            claims["role"] = role;
        }

        if (extraClaims is not null)
        {
            foreach (var (key, value) in extraClaims)
            {
                claims[key] = value;
            }
        }

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = Audience,
            Claims = claims,
            IssuedAt = issuedAt.UtcDateTime,
            NotBefore = issuedAt.UtcDateTime,
            Expires = issuedAt.UtcDateTime.AddHours(1),
            SigningCredentials = new SigningCredentials(SigningKey, SecurityAlgorithms.HmacSha256),
        };
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(descriptor);
    }
}
