using Codesense.AuthStack.Tests.TestSupport;

namespace Codesense.AuthStack.Tests.Endpoints;

public class LoginEndpointTests
{
    [Fact]
    public async Task Login_KnownProvider_RedirectsToProviderUrl()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.GetAsync("/api/v1/auth/login?provider=test",
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location?.ToString();
        Assert.NotNull(location);
        Assert.StartsWith("https://test.provider/authorize", location);
        Assert.Contains("state=", location);
    }

    [Fact]
    public async Task Login_UnknownProvider_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.GetAsync("/api/v1/auth/login?provider=unknown");

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Login_NoProviders_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync(includeTestProvider: false);
        var response = await web.Client.GetAsync("/api/v1/auth/login?provider=google");

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Login_MissingProvider_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.GetAsync("/api/v1/auth/login");

        // ASP.NET model binding fails when required parameter is missing
        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Login_EmptyProvider_ReturnsBadRequest()
    {
        await using var web = await TestWebApp.CreateAsync();
        var response = await web.Client.GetAsync("/api/v1/auth/login?provider=");

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }
}
