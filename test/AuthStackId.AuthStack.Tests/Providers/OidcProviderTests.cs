using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Exceptions;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers.Oidc;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Moq;
using Moq.Protected;

namespace AuthStackId.AuthStack.Tests.Providers;

public class OidcProviderTests
{
    private static readonly RsaSecurityKey TestKey;
    private const string TestIssuer   = "https://test.issuer";
    private const string TestAudience = "test-client-id";

    static OidcProviderTests()
    {
        TestKey = new RsaSecurityKey(RSA.Create(2048));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static IOptionsMonitor<AuthStackOptions> CreateOptions(
        string? issuerOverride = null, string? scopes = null)
    {
        var entry = new ProviderEntry
        {
            Type           = "oidc",
            ClientId       = TestAudience,
            ClientSecret   = "secret",
            IssuerOverride = issuerOverride,
            Scopes         = scopes ?? "openid email profile"
        };
        var opts = new AuthStackOptions
        {
            Providers = new Dictionary<string, ProviderEntry> { ["test-oidc"] = entry }
        };
        var monitor = new Mock<IOptionsMonitor<AuthStackOptions>>();
        monitor.Setup(m => m.CurrentValue).Returns(opts);
        return monitor.Object;
    }

    private static string BuildIdToken(
        string issuer, string audience, string email,
        // Verified by default: every test that is not about verification needs a token that passes
        // it. Pass null explicitly to omit the claim.
        string? nonce = null, bool? emailVerified = true,
        string? name = null, string? givenName = null, string? familyName = null,
        DateTime? expires = null)
    {
        var claims = new List<Claim>
        {
            new("email", email),
            new("sub",   "user-123")
        };
        if (nonce         is not null) claims.Add(new("nonce",          nonce));
        if (emailVerified is not null) claims.Add(new("email_verified", emailVerified.Value.ToString().ToLower()));
        if (name          is not null) claims.Add(new("name",           name));
        if (givenName     is not null) claims.Add(new("given_name",     givenName));
        if (familyName    is not null) claims.Add(new("family_name",    familyName));

        return new JwtSecurityTokenHandler().CreateEncodedJwt(new SecurityTokenDescriptor
        {
            Subject            = new ClaimsIdentity(claims),
            Issuer             = issuer,
            Audience           = audience,
            Expires            = expires ?? DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(TestKey, SecurityAlgorithms.RsaSha256)
        });
    }

    /// <summary>Creates a TestableOidcProvider with a token endpoint that returns the given idToken.</summary>
    private static TestableOidcProvider CreateProvider(string idToken, IOptionsMonitor<AuthStackOptions>? opts = null)
    {
        var tokenResponse = JsonSerializer.Serialize(new { id_token = idToken });
        var handler       = new Mock<HttpMessageHandler>();
        handler.Protected()
            .Setup<Task<HttpResponseMessage>>("SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(), ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(tokenResponse, Encoding.UTF8, "application/json")
            });

        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(f => f.CreateClient(It.IsAny<string>()))
               .Returns(new HttpClient(handler.Object));

        var config = new OpenIdConnectConfiguration
        {
            Issuer                = TestIssuer,
            TokenEndpoint         = "https://test.issuer/token",
            AuthorizationEndpoint = "https://test.issuer/authorize"
        };
        config.SigningKeys.Add(TestKey);

        return new TestableOidcProvider(config, factory.Object, opts ?? CreateOptions());
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    [Fact]
    public async Task ExchangeCodeAsync_ValidToken_ReturnsUserInfo()
    {
        var provider = CreateProvider(BuildIdToken(TestIssuer, TestAudience, "user@example.com", name: "Test User"));

        var result = await provider.ExchangeCodeAsync("code", "https://example.com/cb");

        Assert.Equal("user@example.com", result.Email);
        Assert.Equal("Test User", result.Name);
    }

    [Fact]
    public async Task ExchangeCodeAsync_NonceMismatch_Throws()
    {
        var provider = CreateProvider(BuildIdToken(TestIssuer, TestAudience, "user@example.com", nonce: "correct-nonce"));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb", oidcNonce: "wrong-nonce"));
    }

    [Fact]
    public async Task ExchangeCodeAsync_MissingNonceClaim_WhenNonceExpected_Throws()
    {
        var provider = CreateProvider(BuildIdToken(TestIssuer, TestAudience, "user@example.com"));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb", oidcNonce: "expected-nonce"));
    }

    [Fact]
    public async Task Refuses_when_email_verified_is_false()
    {
        var provider = CreateProvider(BuildIdToken(TestIssuer, TestAudience, "user@example.com", emailVerified: false));

        await Assert.ThrowsAsync<EmailVerificationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));
    }

    /// <summary>
    /// The fix. An absent claim used to be treated as trust, which let any provider that does not
    /// send it assert any address at all.
    /// </summary>
    [Fact]
    public async Task Refuses_when_email_verified_is_absent()
    {
        var provider = CreateProvider(
            BuildIdToken(TestIssuer, TestAudience, "user@example.com", emailVerified: null));

        await Assert.ThrowsAsync<EmailVerificationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));
    }

    [Fact]
    public async Task Reports_the_verification_basis_and_subject()
    {
        var provider = CreateProvider(BuildIdToken(TestIssuer, TestAudience, "user@example.com"));

        var result = await provider.ExchangeCodeAsync("code", "https://example.com/cb");

        Assert.Equal(EmailVerification.VerifiedClaim, result.VerifiedBy);
        Assert.Equal("user-123", result.Subject);
    }

    [Fact]
    public async Task ExchangeCodeAsync_NameFallback_GivenPlusFamily()
    {
        var provider = CreateProvider(
            BuildIdToken(TestIssuer, TestAudience, "user@example.com", givenName: "Jane", familyName: "Doe"));

        var result = await provider.ExchangeCodeAsync("code", "https://example.com/cb");

        Assert.Equal("Jane Doe", result.Name);
    }

    [Fact]
    public async Task ExchangeCodeAsync_NameFallback_PreferredUsername_WhenNameAbsent()
    {
        var claims = new List<Claim>
        {
            new("email",              "user@example.com"),
            new("email_verified",     "true"),
            new("preferred_username", "jdoe"),
            new("sub",                "u1")
        };
        var token = new JwtSecurityTokenHandler().CreateEncodedJwt(new SecurityTokenDescriptor
        {
            Subject            = new ClaimsIdentity(claims),
            Issuer             = TestIssuer,
            Audience           = TestAudience,
            Expires            = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(TestKey, SecurityAlgorithms.RsaSha256)
        });
        var provider = CreateProvider(token);

        var result = await provider.ExchangeCodeAsync("code", "https://example.com/cb");

        Assert.Equal("jdoe", result.Name);
    }

    [Fact]
    public async Task ExchangeCodeAsync_NoEmailClaim_IsRefusedEvenWithAPreferredUsername()
    {
        // email_verified vouches for the email claim. A username is not an address the provider
        // checked, and a generic provider may let people pick theirs, so it is never taken for one.
        var claims = new List<Claim>
        {
            new("email_verified",     "true"),
            new("preferred_username", "victim@example.com"),
            new("sub",                "u1")
        };
        var token = new JwtSecurityTokenHandler().CreateEncodedJwt(new SecurityTokenDescriptor
        {
            Subject            = new ClaimsIdentity(claims),
            Issuer             = TestIssuer,
            Audience           = TestAudience,
            Expires            = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(TestKey, SecurityAlgorithms.RsaSha256)
        });
        var provider = CreateProvider(token);

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));

        Assert.Contains("missing the email claim", failure.Message);
    }

    [Fact]
    public async Task ExchangeCodeAsync_IssuerOverride_AcceptsOverriddenIssuer()
    {
        var idToken = BuildIdToken("https://different.issuer", TestAudience, "user@example.com");
        var provider = CreateProvider(idToken, CreateOptions(issuerOverride: "https://different.issuer"));

        var result = await provider.ExchangeCodeAsync("code", "https://example.com/cb");

        Assert.Equal("user@example.com", result.Email);
    }

    [Fact]
    public async Task ExchangeCodeAsync_IssuerOverride_RejectsNonMatchingIssuer()
    {
        var idToken = BuildIdToken("https://different.issuer", TestAudience, "user@example.com");
        var provider = CreateProvider(idToken); // no override → expects TestIssuer

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));
    }

    [Fact]
    public async Task ExchangeCodeAsync_WithCodeVerifier_IncludesItInTokenRequest()
    {
        string? capturedBody = null;
        var handler = new Mock<HttpMessageHandler>();
        handler.Protected()
            .Setup<Task<HttpResponseMessage>>("SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(), ItExpr.IsAny<CancellationToken>())
            .Returns(async (HttpRequestMessage req, CancellationToken _) =>
            {
                capturedBody = await req.Content!.ReadAsStringAsync();
                var idToken  = BuildIdToken(TestIssuer, TestAudience, "u@e.com");
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        JsonSerializer.Serialize(new { id_token = idToken }),
                        Encoding.UTF8, "application/json")
                };
            });

        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(f => f.CreateClient(It.IsAny<string>())).Returns(new HttpClient(handler.Object));

        var config = new OpenIdConnectConfiguration
        {
            Issuer        = TestIssuer,
            TokenEndpoint = "https://test.issuer/token",
            AuthorizationEndpoint = "https://test.issuer/authorize"
        };
        config.SigningKeys.Add(TestKey);
        var provider = new TestableOidcProvider(config, factory.Object, CreateOptions());

        await provider.ExchangeCodeAsync("code", "https://example.com/cb", codeVerifier: "my-verifier");

        Assert.Contains("code_verifier=my-verifier", capturedBody);
    }

    [Fact]
    public async Task ExchangeCodeAsync_WithoutCodeVerifier_OmitsItFromTokenRequest()
    {
        string? capturedBody = null;
        var handler = new Mock<HttpMessageHandler>();
        handler.Protected()
            .Setup<Task<HttpResponseMessage>>("SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(), ItExpr.IsAny<CancellationToken>())
            .Returns(async (HttpRequestMessage req, CancellationToken _) =>
            {
                capturedBody = await req.Content!.ReadAsStringAsync();
                var idToken  = BuildIdToken(TestIssuer, TestAudience, "u@e.com");
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        JsonSerializer.Serialize(new { id_token = idToken }),
                        Encoding.UTF8, "application/json")
                };
            });

        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(f => f.CreateClient(It.IsAny<string>())).Returns(new HttpClient(handler.Object));

        var config = new OpenIdConnectConfiguration
        {
            Issuer        = TestIssuer,
            TokenEndpoint = "https://test.issuer/token",
            AuthorizationEndpoint = "https://test.issuer/authorize"
        };
        config.SigningKeys.Add(TestKey);
        var provider = new TestableOidcProvider(config, factory.Object, CreateOptions());

        await provider.ExchangeCodeAsync("code", "https://example.com/cb");

        Assert.DoesNotContain("code_verifier", capturedBody);
    }

    [Fact]
    public void BuildAuthorizationUrl_IncludesPkceParams_WhenChallengeProvided()
    {
        var config = new OpenIdConnectConfiguration
        {
            AuthorizationEndpoint = "https://test.issuer/authorize"
        };
        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(f => f.CreateClient(It.IsAny<string>())).Returns(new HttpClient());
        var provider = new TestableOidcProvider(config, factory.Object, CreateOptions());

        var url = provider.BuildAuthorizationUrl("https://app.example.com/cb", "state-xyz", codeChallenge: "ch-abc");

        Assert.Contains("code_challenge=ch-abc", url);
        Assert.Contains("code_challenge_method=S256", url);
    }

    [Fact]
    public void BuildAuthorizationUrl_OmitsPkceParams_WhenChallengeIsNull()
    {
        var config = new OpenIdConnectConfiguration
        {
            AuthorizationEndpoint = "https://test.issuer/authorize"
        };
        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(f => f.CreateClient(It.IsAny<string>())).Returns(new HttpClient());
        var provider = new TestableOidcProvider(config, factory.Object, CreateOptions());

        var url = provider.BuildAuthorizationUrl("https://app.example.com/cb", "state-xyz");

        Assert.DoesNotContain("code_challenge", url);
        Assert.DoesNotContain("code_challenge_method", url);
    }

    [Fact]
    public void BuildAuthorizationUrl_IncludesNonce_WhenProvided()
    {
        var config = new OpenIdConnectConfiguration { AuthorizationEndpoint = "https://test.issuer/authorize" };
        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(f => f.CreateClient(It.IsAny<string>())).Returns(new HttpClient());
        var provider = new TestableOidcProvider(config, factory.Object, CreateOptions());

        var url = provider.BuildAuthorizationUrl("https://app/cb", "s", oidcNonce: "n123");

        Assert.Contains("nonce=n123", url);
    }

    [Fact]
    public void BuildAuthorizationUrl_OmitsNonce_WhenNull()
    {
        var config = new OpenIdConnectConfiguration { AuthorizationEndpoint = "https://test.issuer/authorize" };
        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(f => f.CreateClient(It.IsAny<string>())).Returns(new HttpClient());
        var provider = new TestableOidcProvider(config, factory.Object, CreateOptions());

        var url = provider.BuildAuthorizationUrl("https://app/cb", "s");

        Assert.DoesNotContain("nonce=", url);
    }

    [Fact]
    public void BuildAuthorizationUrl_UsesCustomScopes()
    {
        var config = new OpenIdConnectConfiguration { AuthorizationEndpoint = "https://test.issuer/authorize" };
        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(f => f.CreateClient(It.IsAny<string>())).Returns(new HttpClient());
        var provider = new TestableOidcProvider(config, factory.Object,
            CreateOptions(scopes: "openid email profile offline_access"));

        var url = provider.BuildAuthorizationUrl("https://app/cb", "s");

        Assert.Contains("offline_access", url);
    }
}

/// <summary>OidcProvider subclass whose ConfigurationManager always answers with the configuration
/// it is given, so unit tests can supply signing keys and endpoints without a discovery server.</summary>
public sealed class TestableOidcProvider : OidcProvider
{
    public TestableOidcProvider(
        OpenIdConnectConfiguration fixedConfig,
        IHttpClientFactory http,
        IOptionsMonitor<AuthStackOptions> options)
        : base(
            configManager: BuildManager(fixedConfig),
            http: http,
            optionsMonitor: options)
    { }

    public override string Name => "test-oidc";

    // The manager fetches through its retriever whenever it decides its cache is stale, and it
    // decides that from a clock the test does not control. A retriever that always returns the
    // same configuration makes every fetch harmless. The earlier version wrote the configuration
    // into the manager's private cache field, and a refresh that ran before the test validated
    // its token replaced it with a configuration that had no signing keys (IDX10500).
    private static ConfigurationManager<OpenIdConnectConfiguration> BuildManager(
        OpenIdConnectConfiguration fixedConfig) =>
        new(
            "https://stub.issuer/.well-known/openid-configuration",
            new FixedConfigurationRetriever(fixedConfig),
            new NoDocumentRetriever());

    private sealed class FixedConfigurationRetriever(OpenIdConnectConfiguration fixedConfig)
        : IConfigurationRetriever<OpenIdConnectConfiguration>
    {
        public Task<OpenIdConnectConfiguration> GetConfigurationAsync(
            string address, IDocumentRetriever retriever, CancellationToken cancel) =>
            Task.FromResult(fixedConfig);
    }

    private sealed class NoDocumentRetriever : IDocumentRetriever
    {
        public Task<string> GetDocumentAsync(string address, CancellationToken cancel) =>
            Task.FromResult(string.Empty);
    }
}
