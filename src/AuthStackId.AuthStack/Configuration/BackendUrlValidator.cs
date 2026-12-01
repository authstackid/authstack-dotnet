using AuthStackId.AuthStack.Providers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>Refuses to start without <see cref="AuthStackOptions.BackendUrl"/> when an OAuth or SAML
/// provider is enabled: the redirect URI sent to the provider, or the SAML callback URL, is built from it. An app on several sites has one
/// in each of <see cref="AuthStackOptions.Sites"/>, which <see cref="AuthStackOptionsValidator"/>
/// requires.</summary>
/// <remarks>
/// That URI is built from configuration only. The request's Host header is the sender's to choose,
/// so a redirect URI built from it would send an authorization code to whatever host an attacker
/// named. The link in a magic-link email goes to the frontend instead, whose address
/// <see cref="AuthStackOptionsValidator"/> already requires (FrontendUrl, or BackendUrl when that
/// is empty). A setup with magic links or passkeys and no OAuth provider still starts with FrontendUrl
/// alone.
/// </remarks>
internal sealed class BackendUrlValidator(IServiceProviderIsService services) : IValidateOptions<AuthStackOptions>
{
    public ValidateOptionsResult Validate(string? name, AuthStackOptions options)
    {
        if (!string.IsNullOrWhiteSpace(options.BackendUrl) || options.Sites.Count > 0)
            return ValidateOptionsResult.Success;

        // Asks the container rather than reading Providers, so a provider the app registers itself
        // counts too, and nothing is built to find out. A SAML entry is no registered provider, and
        // its callback URL is built from BackendUrl the same way.
        if (!services.IsService(typeof(IAuthStackOAuthProvider)) && !options.Providers.Values.Any(entry => entry.IsSaml))
            return ValidateOptionsResult.Success;

        return ValidateOptionsResult.Fail(
            "AuthStackOptions.BackendUrl must be configured when OAuth or SAML providers are enabled. " +
            "The redirect URI sent to an OAuth provider, and a SAML provider's callback URL, are built " +
            "from it, never from the request's Host header, which whoever sends the request controls.");
    }
}
