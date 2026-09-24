using AuthStackId.AuthStack.Configuration;

namespace AuthStackId.AuthStack.Tests.Configuration;

public class ProviderEntryTests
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
        // The reason startup validation refuses a Microsoft entry that states no Tenant: an omitted
        // value reads as saying nothing while admitting every Entra tenant.
        var entry = new ProviderEntry { Type = "oidc" };

        Assert.Equal(
            "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration",
            entry.GetMetadataAddress());
    }

    [Fact]
    public void DefaultValues_AreCorrect()
    {
        var entry = new ProviderEntry();

        Assert.Null(entry.Tenant);
        Assert.Null(entry.MetadataAddress);
        Assert.Null(entry.EmailTrust);
        Assert.Equal(24, entry.MetadataCacheHours);
        Assert.Equal(12, entry.MetadataRefreshIntervalHours);
        Assert.Equal(60, entry.HttpTimeoutSeconds);
        Assert.Equal("openid email profile", entry.Scopes);
        Assert.Null(entry.IssuerOverride);
    }

    [Fact]
    public void Scopes_CanBeOverridden()
    {
        var entry = new ProviderEntry { Scopes = "openid email profile offline_access" };

        Assert.Equal("openid email profile offline_access", entry.Scopes);
    }

    [Fact]
    public void IssuerOverride_CanBeSet()
    {
        var entry = new ProviderEntry { IssuerOverride = "https://www.facebook.com" };

        Assert.Equal("https://www.facebook.com", entry.IssuerOverride);
    }
}
