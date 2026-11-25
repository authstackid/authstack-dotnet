using System.Net;
using System.Text;
using AuthStackId.AuthStack.Extensions;
using AuthStackId.AuthStack.Providers;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Providers;

/// <summary>Every request a provider makes times out after its <c>HttpTimeoutSeconds</c>, with the
/// providers and their clients as <c>AddAuthStack</c> registers them. A request that hangs here
/// would otherwise wait HttpClient's default 100 seconds.</summary>
public class ProviderHttpTimeoutTests
{
    /// <summary>Far longer than the one second the providers are given, far shorter than the default.</summary>
    private static readonly TimeSpan Bound = TimeSpan.FromSeconds(20);

    [Theory]
    [InlineData("google")]
    [InlineData("microsoft")]
    [InlineData("okta")]
    public async Task A_token_request_to_an_oidc_provider_that_hangs_fails_after_HttpTimeoutSeconds(string providerId)
    {
        // Google's discovery document has a fixed address, so its fake provider takes Google's issuer.
        var issuer = providerId == "google" ? "https://accounts.google.com" : $"https://{providerId}.example.com";
        using var server = new FakeOidcServer(issuer, FakeOidcServer.NewKey("signing-key")) { TokenEndpointHangs = true };
        var settings = ProviderSettings(providerId, "oidc");
        settings[$"AuthStack:Providers:{providerId}:MetadataAddress"] = server.MetadataAddress;
        if (providerId == "microsoft")
        {
            settings["AuthStack:Providers:microsoft:Tenant"]       = "common";
            settings["AuthStack:Providers:microsoft:EmailTrust:0"] = "DomainOwnerVerified";
            settings["AuthStack:Providers:microsoft:EmailTrust:1"] = "TenantRestricted";
        }

        await AssertTimesOutAsync(providerId, settings, server);
    }

    [Theory]
    [InlineData(FakeGitHub.TokenUrl)]
    [InlineData(FakeGitHub.ProfileUrl)]
    [InlineData(FakeGitHub.EmailsUrl)]
    public async Task A_request_to_github_that_hangs_fails_after_HttpTimeoutSeconds(string hangingUrl)
    {
        using var github = new FakeGitHub(hangingUrl);

        await AssertTimesOutAsync("github", ProviderSettings("github", "oauth"), github);
    }

    /// <summary>The settings of an app with one provider, whose requests time out after a second.</summary>
    private static Dictionary<string, string?> ProviderSettings(string providerId, string type) => new()
    {
        ["AuthStack:JwtSecret"]   = "test-secret-must-be-at-least-32-chars!!",
        ["AuthStack:JwtIssuer"]   = "test-issuer",
        ["AuthStack:BackendUrl"]  = "https://api.example.com",
        ["AuthStack:FrontendUrl"] = "https://app.example.com",
        [$"AuthStack:Providers:{providerId}:Type"]               = type,
        [$"AuthStack:Providers:{providerId}:ClientId"]           = "client-id",
        [$"AuthStack:Providers:{providerId}:ClientSecret"]       = "client-secret",
        [$"AuthStack:Providers:{providerId}:HttpTimeoutSeconds"] = "1"
    };

    /// <summary>Signs in with the provider, every client of the app served by
    /// <paramref name="providerServer"/>, and expects HttpClient's timeout.</summary>
    private static async Task AssertTimesOutAsync(
        string providerId, Dictionary<string, string?> settings, HttpMessageHandler providerServer)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthStack(new ConfigurationBuilder().AddInMemoryCollection(settings).Build());
        services.ConfigureHttpClientDefaults(client => client.ConfigurePrimaryHttpMessageHandler(() => providerServer));
        await using var app = services.BuildServiceProvider();
        using var scope = app.CreateScope();
        var provider = scope.ServiceProvider.GetServices<IAuthStackOAuthProvider>().Single(p => p.Name == providerId);

        var failure = await Assert.ThrowsAsync<TaskCanceledException>(() =>
            provider.ExchangeCodeAsync("code", "https://api.example.com/authstack/oauth/callback").WaitAsync(Bound));

        Assert.IsType<TimeoutException>(failure.InnerException);
    }

    /// <summary>GitHub's token, profile and email endpoints, one of which never answers.</summary>
    private sealed class FakeGitHub(string hangingUrl) : HttpMessageHandler
    {
        public const string TokenUrl   = "https://github.com/login/oauth/access_token";
        public const string ProfileUrl = "https://api.github.com/user";
        public const string EmailsUrl  = "https://api.github.com/user/emails";

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.ToString();
            if (url == hangingUrl)
                await Task.Delay(Timeout.Infinite, cancellationToken);

            return url switch
            {
                TokenUrl   => Json("""{ "access_token": "gho_test" }"""),
                ProfileUrl => Json("""{ "id": 1, "login": "octocat", "name": "Octo Cat" }"""),
                EmailsUrl  => Json("""[{ "email": "octocat@example.com", "primary": true, "verified": true }]"""),
                _          => new HttpResponseMessage(HttpStatusCode.NotFound)
            };
        }

        private static HttpResponseMessage Json(string body) =>
            new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }
}
