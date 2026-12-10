using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

namespace AspNetAuthSessionRevocation.Tests;

public sealed class RevocationAppFactory : WebApplicationFactory<Program>
{
    public FakeTimeProvider Time { get; } = new(new DateTimeOffset(2026, 6, 1, 8, 0, 0, TimeSpan.Zero));

    public Action<SessionRevocationOptions>? ConfigureRevocation { get; init; }

    public Action<IServiceCollection>? ConfigureExtraServices { get; init; }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<TimeProvider>(Time);
            if (ConfigureRevocation is not null)
            {
                services.Configure(ConfigureRevocation);
            }

            ConfigureExtraServices?.Invoke(services);
        });
    }

    public async Task<HttpClient> LoginJwtAsync(string user, string? role = null)
    {
        var anonymous = CreateClient();
        var url = $"/login/jwt?user={Uri.EscapeDataString(user)}" + (role is null ? string.Empty : $"&role={role}");
        var response = await anonymous.PostAsync(url, null);
        response.EnsureSuccessStatusCode();
        var token = await response.Content.ReadAsStringAsync();

        var client = CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }
}
