using AuthStackId.AuthStack.Configuration;

namespace AuthStackId.AuthStack.Providers;

/// <summary>Names the HTTP client a built-in provider makes every request with: the discovery
/// document, the signing keys, the token request and, for GitHub, the profile and the email
/// addresses. <c>AddAuthStack</c> registers it with the provider's
/// <see cref="ProviderEntry.HttpTimeoutSeconds"/> as its timeout.</summary>
internal static class ProviderHttpClient
{
    /// <summary>The name of the client the SAML providers added in the admin area share. They come after the
    /// clients are registered, so it has no timeout of its own: each request ends at its provider's
    /// <see cref="ProviderEntry.HttpTimeoutSeconds"/> through its cancellation token. A name no provider can
    /// have: a provider's id has no colon.</summary>
    public const string StoredSaml = "authstack-saml:stored";

    /// <summary>The client's name for the provider with id <paramref name="providerId"/>.</summary>
    public static string NameFor(string providerId) => $"authstack-{providerId}";
}
