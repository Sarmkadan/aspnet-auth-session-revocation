using System.Security.Claims;
using AspNetAuthSessionRevocation;
using AspNetAuthSessionRevocation.TestApp;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.MapInboundClaims = false;
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidIssuer = TestTokens.Issuer,
            ValidAudience = TestTokens.Audience,
            IssuerSigningKey = TestTokens.SigningKey,
            ValidateLifetime = false,
            NameClaimType = "sub",
            RoleClaimType = "role",
        };
    })
    .AddCookie();

builder.Services.AddSessionRevocation();

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

app.MapPost("/login/jwt", async (string user, string? role, HttpContext http, SessionRevocationService sessions, TimeProvider time) =>
{
    var session = await sessions.StartSessionAsync(user, http.Request.Headers.UserAgent.ToString());
    return Results.Text(TestTokens.Create(user, session.SessionId, time.GetUtcNow(), role));
});

app.MapPost("/login/cookie", async (string user, HttpContext http) =>
{
    var identity = new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, user)], CookieAuthenticationDefaults.AuthenticationScheme);
    await http.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity));
    return Results.Ok();
});

app.MapGet("/me", (ClaimsPrincipal user) => Results.Text(user.FindFirst("sid")?.Value ?? string.Empty))
    .RequireAuthorization();

app.MapGet("/cookie/me", (ClaimsPrincipal user) => Results.Text(user.FindFirst("sid")?.Value ?? string.Empty))
    .RequireAuthorization(p => p.AddAuthenticationSchemes(CookieAuthenticationDefaults.AuthenticationScheme).RequireAuthenticatedUser());

app.MapSessionManagement();
app.MapSessionManagement("/account/sessions");

await app.RunAsync();

/// <summary>Entry point marker for the test factory.</summary>
public partial class Program;
