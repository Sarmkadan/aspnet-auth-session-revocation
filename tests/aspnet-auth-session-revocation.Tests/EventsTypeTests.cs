using AspNetAuthSessionRevocation.TestApp;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;

namespace AspNetAuthSessionRevocation.Tests;

public class EventsTypeTests
{
    [Fact]
    public async Task Jwt_bearer_events_type_fails_host_start()
    {
        await using var app = new RevocationAppFactory
        {
            ConfigureExtraServices = services =>
            {
                services.AddScoped<CustomJwtBearerEvents>();
                services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o => o.EventsType = typeof(CustomJwtBearerEvents));
            },
        };

        var ex = Assert.Throws<InvalidOperationException>(() => app.CreateClient());

        Assert.Contains("JwtBearerOptions.EventsType", ex.Message);
    }

    [Fact]
    public async Task Cookie_events_type_fails_host_start()
    {
        await using var app = new RevocationAppFactory
        {
            ConfigureExtraServices = services =>
            {
                services.AddScoped<CustomCookieEvents>();
                services.Configure<CookieAuthenticationOptions>(CookieAuthenticationDefaults.AuthenticationScheme, o => o.EventsType = typeof(CustomCookieEvents));
            },
        };

        var ex = Assert.Throws<InvalidOperationException>(() => app.CreateClient());

        Assert.Contains("CookieAuthenticationOptions.EventsType", ex.Message);
    }

    private sealed class CustomJwtBearerEvents : JwtBearerEvents;

    private sealed class CustomCookieEvents : CookieAuthenticationEvents;
}
