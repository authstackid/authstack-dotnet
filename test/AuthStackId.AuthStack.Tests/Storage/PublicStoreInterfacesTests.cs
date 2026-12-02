using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;

namespace AuthStackId.AuthStack.Tests.Storage;

public class PublicStoreInterfacesTests
{
    // Keep this list equal to the rows of the "Your own store" table in the storage docs
    // (docs-site/src/content/docs/backend/storage.md of the pages repo). An interface added or made
    // public here needs its row there, and a row removed there leaves the interface internal.
    private static readonly string[] DocumentedStoreInterfaces =
    [
        "IAuthStackAuditStore",
        "IAuthStackChallengeStore",
        "IAuthStackCredentialStore",
        "IAuthStackMagicLinkStore",
        "IAuthStackSamlAttemptStore",
        "IAuthStackSamlProviderStore",
        "IAuthStackSessionQuery",
        "IAuthStackSessionStore",
        "IAuthStackStateStore",
        "IAuthStackStatsStore",
        "IAuthStackUserQuery",
        "IAuthStackUserReindex",
        "IAuthStackUserStore",
    ];

    [Fact]
    public void Public_storage_interfaces_are_the_ones_the_docs_name()
    {
        var publicInterfaces = typeof(IAuthStackUserStore).Assembly.GetExportedTypes()
            .Where(type => type.IsInterface && type.Namespace == typeof(IAuthStackUserStore).Namespace)
            .Select(type => type.Name)
            .Order(StringComparer.Ordinal);

        Assert.Equal(DocumentedStoreInterfaces, publicInterfaces);
    }

    [Fact]
    public void Magic_link_token_is_public_so_a_store_of_your_own_can_hold_it()
    {
        Assert.True(typeof(MagicLinkToken).IsPublic);
    }
}
