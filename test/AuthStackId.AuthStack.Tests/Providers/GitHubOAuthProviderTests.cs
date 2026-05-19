using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Providers.GitHub;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using Moq.Protected;

namespace AuthStackId.AuthStack.Tests.Providers;

public class GitHubOAuthProviderTests
{
    private static IOptions<AuthStackOptions> CreateOptions() =>
        Microsoft.Extensions.Options.Options.Create(new AuthStackOptions
        {
            Providers = new Dictionary<string, ProviderEntry>
            {
                ["github"] = new ProviderEntry
                {
                    Type         = "oauth",
                    ClientId     = "test-client-id",
                    ClientSecret = "test-client-secret"
                }
            }
        });

    private static IHttpClientFactory CreateHttpFactory(HttpResponseMessage response)
    {
        var handler = new Mock<HttpMessageHandler>();
        handler.Protected()
            .Setup<Task<HttpResponseMessage>>("SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(response);

        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(f => f.CreateClient(It.IsAny<string>()))
               .Returns(new HttpClient(handler.Object));
        return factory.Object;
    }

    [Fact]
    public void Name_ReturnsGitHub()
    {
        var provider = new GitHubOAuthProvider(CreateHttpFactory(new HttpResponseMessage()), CreateOptions());

        Assert.Equal("github", provider.Name);
    }

    [Fact]
    public void BuildAuthorizationUrl_ContainsRequiredParams_WithoutPkce()
    {
        var provider = new GitHubOAuthProvider(CreateHttpFactory(new HttpResponseMessage()), CreateOptions());

        var url = provider.BuildAuthorizationUrl("https://example.com/cb", "my-state");

        Assert.Contains("client_id=test-client-id", url);
        Assert.Contains("scope=user%3Aemail", url);
        Assert.Contains($"state={Uri.EscapeDataString("my-state")}", url);
        Assert.DoesNotContain("code_challenge", url);
    }

    [Fact]
    public void BuildAuthorizationUrl_IncludesPkceParams_WhenChallengeProvided()
    {
        var provider = new GitHubOAuthProvider(CreateHttpFactory(new HttpResponseMessage()), CreateOptions());

        var url = provider.BuildAuthorizationUrl("https://example.com/cb", "state", codeChallenge: "challenge-abc");

        Assert.Contains("code_challenge=challenge-abc", url);
        Assert.Contains("code_challenge_method=S256", url);
    }

    [Fact]
    public async Task ExchangeCodeAsync_IncludesCodeVerifier_InTokenRequest()
    {
        string? capturedBody = null;
        var handler = new Mock<HttpMessageHandler>();
        handler.Protected()
            .Setup<Task<HttpResponseMessage>>("SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Returns(async (HttpRequestMessage req, CancellationToken _) =>
            {
                // Read content before HttpClient disposes it; only the token POST has content.
                if (req.Content is not null)
                    capturedBody = await req.Content.ReadAsStringAsync();
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new
                    {
                        access_token = "gha_token",
                        login        = "testuser",
                        email        = "user@example.com",
                        name         = "Test User"
                    })
                };
            });

        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(f => f.CreateClient(It.IsAny<string>()))
               .Returns(new HttpClient(handler.Object));

        var provider = new GitHubOAuthProvider(factory.Object, CreateOptions());

        try
        {
            await provider.ExchangeCodeAsync("auth-code", "https://example.com/cb", codeVerifier: "my-verifier");
        }
        catch { /* profile parsing may fail — we only care about the token request body */ }

        Assert.NotNull(capturedBody);
        Assert.Contains("code_verifier=my-verifier", capturedBody);
    }

    [Fact]
    public async Task ExchangeCodeAsync_OmitsCodeVerifier_WhenNull()
    {
        string? capturedBody = null;
        var handler = new Mock<HttpMessageHandler>();
        handler.Protected()
            .Setup<Task<HttpResponseMessage>>("SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .Returns(async (HttpRequestMessage req, CancellationToken _) =>
            {
                if (req.Content is not null)
                    capturedBody = await req.Content.ReadAsStringAsync();
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new { access_token = "gha_token" })
                };
            });

        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(f => f.CreateClient(It.IsAny<string>()))
               .Returns(new HttpClient(handler.Object));

        var provider = new GitHubOAuthProvider(factory.Object, CreateOptions());

        try
        {
            await provider.ExchangeCodeAsync("auth-code", "https://example.com/cb");
        }
        catch { }

        Assert.NotNull(capturedBody);
        Assert.DoesNotContain("code_verifier", capturedBody);
    }
}
