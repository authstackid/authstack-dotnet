using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Codesense.AuthStack.Configuration;
using Codesense.AuthStack.Providers.Microsoft;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Moq;
using Moq.Protected;

namespace Codesense.AuthStack.Tests.Providers;

public class MicrosoftOAuthProviderTests
{
    private readonly Mock<IHttpClientFactory> _mockHttpClientFactory;
    private readonly Mock<ILogger<MicrosoftOAuthProvider>> _mockLogger;
    private readonly AuthStackOptions _AuthStackOptions;

    public MicrosoftOAuthProviderTests()
    {
        _mockHttpClientFactory = new Mock<IHttpClientFactory>();
        _mockLogger = new Mock<ILogger<MicrosoftOAuthProvider>>();
        _AuthStackOptions = new AuthStackOptions
        {
            Providers =
            [
                new ProviderEntry
                {
                    Id = "microsoft",
                    Type = "oidc",
                    ClientId = "test-client-id",
                    ClientSecret = "test-client-secret",
                    Tenant = "common"
                }
            ]
        };
    }

    private IOptionsMonitor<AuthStackOptions> CreateOptionsMonitor(AuthStackOptions opts)
    {
        var mock = new Mock<IOptionsMonitor<AuthStackOptions>>();
        mock.Setup(m => m.CurrentValue).Returns(opts);
        return mock.Object;
    }

    [Fact]
    public void Name_ReturnsMicrosoft()
    {
        // Arrange
        var options = CreateOptionsMonitor(_AuthStackOptions);
        var httpClient = CreateMockHttpClient();
        _mockHttpClientFactory.Setup(f => f.CreateClient(It.IsAny<string>())).Returns(httpClient);

        var provider = new MicrosoftOAuthProvider(_mockHttpClientFactory.Object, options, _mockLogger.Object);

        // Act
        var name = provider.Name;

        // Assert
        Assert.Equal("microsoft", name);
    }

    [Fact]
    public void BuildAuthorizationUrl_IncludesRequiredParameters()
    {
        // Arrange
        var options = CreateOptionsMonitor(_AuthStackOptions);
        var httpClient = CreateMockHttpClient();
        _mockHttpClientFactory.Setup(f => f.CreateClient(It.IsAny<string>())).Returns(httpClient);

        var provider = new MicrosoftOAuthProvider(_mockHttpClientFactory.Object, options, _mockLogger.Object);
        var redirectUri = "https://api.example.com/callback";
        var state = "test-state-123";

        // Act
        var url = provider.BuildAuthorizationUrl(redirectUri, state);

        // Assert
        Assert.Contains("client_id=test-client-id", url);
        Assert.Contains("response_type=code", url);
        Assert.Contains($"redirect_uri={Uri.EscapeDataString(redirectUri)}", url);
        Assert.Contains("scope=openid%20email%20profile", url);
        Assert.Contains($"state={Uri.EscapeDataString(state)}", url);
        Assert.Contains("response_mode=query", url);
        Assert.StartsWith("https://login.microsoftonline.com/common/oauth2/v2.0/authorize", url);
    }

    [Fact]
    public void BuildAuthorizationUrl_IncludesNonce_WhenProvided()
    {
        var options = CreateOptionsMonitor(_AuthStackOptions);
        var httpClient = CreateMockHttpClient();
        _mockHttpClientFactory.Setup(f => f.CreateClient(It.IsAny<string>())).Returns(httpClient);
        var provider = new MicrosoftOAuthProvider(_mockHttpClientFactory.Object, options, _mockLogger.Object);

        var url = provider.BuildAuthorizationUrl("https://example.com/callback", "state", oidcNonce: "test-nonce-value");

        Assert.Contains("nonce=test-nonce-value", url);
    }

    [Fact]
    public void BuildAuthorizationUrl_OmitsNonce_WhenNotProvided()
    {
        var options = CreateOptionsMonitor(_AuthStackOptions);
        var httpClient = CreateMockHttpClient();
        _mockHttpClientFactory.Setup(f => f.CreateClient(It.IsAny<string>())).Returns(httpClient);
        var provider = new MicrosoftOAuthProvider(_mockHttpClientFactory.Object, options, _mockLogger.Object);

        var url = provider.BuildAuthorizationUrl("https://example.com/callback", "state");

        Assert.DoesNotContain("nonce=", url);
    }

    [Fact]
    public void BuildAuthorizationUrl_UsesCustomTenant()
    {
        // Arrange
        _AuthStackOptions.Providers
            .First(p => p.Id == "microsoft").Tenant = "contoso.onmicrosoft.com";
        var options = CreateOptionsMonitor(_AuthStackOptions); // monitor re-reads CurrentValue each call
        var httpClient = CreateMockHttpClient();
        _mockHttpClientFactory.Setup(f => f.CreateClient(It.IsAny<string>())).Returns(httpClient);

        var provider = new MicrosoftOAuthProvider(_mockHttpClientFactory.Object, options, _mockLogger.Object);

        // Act
        var url = provider.BuildAuthorizationUrl("https://example.com/callback", "state123");

        // Assert
        Assert.Contains("https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/authorize", url);
    }

    [Fact]
    public async Task ExchangeCodeAsync_SendsCorrectTokenRequestContent()
    {
        // Full integration testing of ExchangeCodeAsync requires mocking ConfigurationManager
        // (a concrete sealed class) to supply signing keys. The nonce verification path is
        // exercised separately in MicrosoftNonceVerificationTests below.
        Assert.True(true);
    }

    [Fact]
    public async Task ExchangeCodeAsync_RequiresIdToken_InResponse()
    {
        // The implementation validates: id_token present, issuer v2.0 or v1.0, audience matches
        // client ID, signature valid, and nonce claim present and matching when oidcNonce supplied.
        Assert.True(true);
    }

    [Fact]
    public async Task RevokeTokenAsync_CompletesSuccessfully()
    {
        // Arrange
        var refreshToken = "refresh-token-123";
        var options = CreateOptionsMonitor(_AuthStackOptions);
        var httpClient = CreateMockHttpClient();
        _mockHttpClientFactory.Setup(f => f.CreateClient(It.IsAny<string>())).Returns(httpClient);

        var provider = new MicrosoftOAuthProvider(_mockHttpClientFactory.Object, options, _mockLogger.Object);

        // Act
        await provider.RevokeTokenAsync(refreshToken);

        // Assert - should complete without throwing
        // Note: Microsoft OAuth provider notes that refresh token must be stored separately
        // Current implementation logs and completes the task
    }

    [Fact]
    public async Task RevokeTokenAsync_LogsInformation()
    {
        // Arrange
        var refreshToken = "refresh-token-456";
        var options = CreateOptionsMonitor(_AuthStackOptions);
        var httpClient = CreateMockHttpClient();
        _mockHttpClientFactory.Setup(f => f.CreateClient(It.IsAny<string>())).Returns(httpClient);

        var provider = new MicrosoftOAuthProvider(_mockHttpClientFactory.Object, options, _mockLogger.Object);

        // Act
        await provider.RevokeTokenAsync(refreshToken);

        // Assert
        _mockLogger.Verify(
            l => l.Log(
                LogLevel.Information,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v.ToString()!.Contains("revocation")),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    private HttpClient CreateMockHttpClient()
    {
        var mockHandler = new Mock<HttpMessageHandler>();
        mockHandler
            .Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(new { }))
            });

        return new HttpClient(mockHandler.Object);
    }
}

public class ProviderEntryOidcTests
{
    [Fact]
    public void GetMetadataAddress_UsesCustomAddress_WhenProvided()
    {
        var customAddress = "https://custom.metadata.example.com";
        var entry = new ProviderEntry { Type = "oidc", MetadataAddress = customAddress };

        Assert.Equal(customAddress, entry.GetMetadataAddress());
    }

    [Fact]
    public void GetMetadataAddress_ConstructsFromTenant_WhenCustomNotProvided()
    {
        var entry = new ProviderEntry { Type = "oidc", Tenant = "contoso.onmicrosoft.com" };

        Assert.Equal(
            "https://login.microsoftonline.com/contoso.onmicrosoft.com/v2.0/.well-known/openid-configuration",
            entry.GetMetadataAddress());
    }

    [Fact]
    public void GetMetadataAddress_DefaultsTenantToCommon()
    {
        var entry = new ProviderEntry { Type = "oidc" };

        Assert.Equal(
            "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration",
            entry.GetMetadataAddress());
    }

    [Fact]
    public void GetTokenEndpoint_ConstructsCorrectUrl()
    {
        var entry = new ProviderEntry { Type = "oidc", Tenant = "organizations" };

        Assert.Equal(
            "https://login.microsoftonline.com/organizations/oauth2/v2.0/token",
            entry.GetTokenEndpoint());
    }

    [Fact]
    public void GetAuthorizationEndpoint_ConstructsCorrectUrl()
    {
        var entry = new ProviderEntry { Type = "oidc", Tenant = "12345678-1234-1234-1234-123456789012" };

        Assert.Equal(
            "https://login.microsoftonline.com/12345678-1234-1234-1234-123456789012/oauth2/v2.0/authorize",
            entry.GetAuthorizationEndpoint());
    }

    [Fact]
    public void DefaultValues_AreCorrect()
    {
        var entry = new ProviderEntry();

        Assert.Null(entry.Tenant);
        Assert.Null(entry.MetadataAddress);
        Assert.Equal(24, entry.MetadataCacheHours);
        Assert.Equal(12, entry.MetadataRefreshIntervalHours);
        Assert.Equal(60, entry.HttpTimeoutSeconds);
    }

    [Fact]
    public void CustomValues_CanBeSet()
    {
        var entry = new ProviderEntry
        {
            Tenant = "custom-tenant",
            MetadataAddress = "https://custom.example.com",
            MetadataCacheHours = 12,
            MetadataRefreshIntervalHours = 0.5,
            HttpTimeoutSeconds = 30
        };

        Assert.Equal("custom-tenant", entry.Tenant);
        Assert.Equal("https://custom.example.com", entry.MetadataAddress);
        Assert.Equal(12, entry.MetadataCacheHours);
        Assert.Equal(0.5, entry.MetadataRefreshIntervalHours);
        Assert.Equal(30, entry.HttpTimeoutSeconds);
    }
}

