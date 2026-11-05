using AuthStackId.AuthStack.Providers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>Refuses to start without <see cref="AuthStackOptions.BackendUrl"/> when a sign-in flow
/// puts the backend's own address in a link that leaves the server: the link in a magic-link email,
/// and the redirect URI sent to an OAuth provider.</summary>
/// <remarks>
/// Those links are built from configuration only. The request's Host header is the sender's to
/// choose, so a magic link built from it would carry a live token to whatever host an attacker
/// named, in a genuine email from the app's own sender. A passkey-only setup sends no such link,
/// and still starts with FrontendUrl alone.
/// </remarks>
internal sealed class BackendUrlValidator(
    IOptions<MagicLinkOptions> magicLink,
    IServiceProviderIsService services) : IValidateOptions<AuthStackOptions>
{
    public ValidateOptionsResult Validate(string? name, AuthStackOptions options)
    {
        if (!string.IsNullOrWhiteSpace(options.BackendUrl))
            return ValidateOptionsResult.Success;

        var flows = new List<string>();
        if (magicLink.Value.IsConfigured)
            flows.Add("magic links");
        // Asks the container rather than reading Providers, so a provider the app registers itself
        // counts too, and nothing is built to find out.
        if (services.IsService(typeof(IAuthStackOAuthProvider)))
            flows.Add("OAuth providers");

        if (flows.Count == 0)
            return ValidateOptionsResult.Success;

        return ValidateOptionsResult.Fail(
            $"AuthStackOptions.BackendUrl must be configured when {string.Join(" and ", flows)} are enabled. " +
            "The link in a magic-link email and the redirect URI sent to an OAuth provider are built " +
            "from it, never from the request's Host header, which whoever sends the request controls.");
    }
}
