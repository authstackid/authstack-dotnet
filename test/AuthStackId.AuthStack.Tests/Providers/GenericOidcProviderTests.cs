using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Providers.Oidc;
using Microsoft.Extensions.Options;
using Moq;

namespace AuthStackId.AuthStack.Tests.Providers;

public class GenericOidcProviderTests
{
    private static IOptionsMonitor<AuthStackOptions> CreateOptions(string providerId, string? metadataAddress)
    {
        var entry = new ProviderEntry
        {
            Type            = "oidc",
            ClientId        = "client-id",
            ClientSecret    = "client-secret",
            MetadataAddress = metadataAddress
        };
        var opts = new AuthStackOptions
        {
            Providers = new Dictionary<string, ProviderEntry> { [providerId] = entry }
        };
        var mock = new Mock<IOptionsMonitor<AuthStackOptions>>();
        mock.Setup(m => m.CurrentValue).Returns(opts);
        return mock.Object;
    }

    private static IHttpClientFactory CreateFactory()
    {
        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(f => f.CreateClient(It.IsAny<string>()))
               .Returns(new HttpClient());
        return factory.Object;
    }

    [Fact]
    public void Name_ReturnsProviderId()
    {
        var provider = new GenericOidcProvider(
            "okta",
            CreateFactory(),
            CreateOptions("okta", "https://dev-xxx.okta.com/.well-known/openid-configuration"));

        Assert.Equal("okta", provider.Name);
    }

    [Fact]
    public void Constructor_ThrowsOnMissingMetadataAddress()
    {
        Assert.Throws<InvalidOperationException>(() =>
            new GenericOidcProvider("bad-provider", CreateFactory(), CreateOptions("bad-provider", null)));
    }

    [Fact]
    public void Constructor_ThrowsOnEmptyMetadataAddress()
    {
        Assert.Throws<InvalidOperationException>(() =>
            new GenericOidcProvider("bad-provider", CreateFactory(), CreateOptions("bad-provider", "")));
    }

    [Fact]
    public void Name_DifferentProviderIds_ReturnCorrectName()
    {
        var keycloak = new GenericOidcProvider(
            "keycloak",
            CreateFactory(),
            CreateOptions("keycloak", "https://auth.example.com/realms/myrealm/.well-known/openid-configuration"));

        var auth0 = new GenericOidcProvider(
            "auth0",
            CreateFactory(),
            CreateOptions("auth0", "https://my-tenant.auth0.com/.well-known/openid-configuration"));

        Assert.Equal("keycloak", keycloak.Name);
        Assert.Equal("auth0",    auth0.Name);
    }
}
