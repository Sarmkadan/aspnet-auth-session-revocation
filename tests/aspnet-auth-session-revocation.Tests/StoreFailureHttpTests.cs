using System.Net;
using AspNetAuthSessionRevocation.TestApp;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace AspNetAuthSessionRevocation.Tests;

public sealed class StoreFailureHttpTests
{
    [Fact]
    public async Task Jwt_request_gets_401_when_snapshot_is_stale_and_store_fails()
    {
        FlakyRevocationStore? store = null;
        await using var app = new RevocationAppFactory
        {
            ConfigureExtraServices = services => services.Replace(ServiceDescriptor.Singleton<IRevocationStore>(sp =>
                store = new FlakyRevocationStore(sp.GetRequiredService<InMemorySessionStore>()))),
        };
        var client = await app.LoginJwtAsync("alice");
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/me")).StatusCode);

        // Refreshes fail from now on, and the store cannot answer a session lookup.
        store!.FailLoadState = true;
        store.FailIsSessionRevoked = true;
        app.Time.Advance(TimeSpan.FromSeconds(31));

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/me")).StatusCode);
    }
}
