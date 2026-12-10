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
    public static string Create(string user, string? sessionId, DateTimeOffset issuedAt, string? role = null)
    {
        var claims = new Dictionary<string, object> { ["sub"] = user };
        if (sessionId is not null)
        {
            claims["sid"] = sessionId;
        }

        if (role is not null)
        {
            claims["role"] = role;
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
