using AuthStackId.AuthStack.Providers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>Refuses a passkey configuration no ceremony could pass, at startup rather than at the
/// first sign-in: the browser enforces the same origin rules and would only say "not allowed".</summary>
/// <remarks>
/// It also refuses passkeys as the only way to sign in. A passkey is added by a signed-in user, so a
/// person needs another method first, which proves their address, and keeps it for a device or
/// browser that can't use the passkey.
/// </remarks>
internal sealed class PasskeyOptionsValidator(
    IOptions<AuthStackOptions> authOptions,
    IOptions<MagicLinkOptions> magicLinkOptions,
    IServiceProviderIsService services) : IValidateOptions<PasskeyOptions>
{
    public ValidateOptionsResult Validate(string? name, PasskeyOptions options)
    {
        if (!options.IsConfigured)
            return ValidateOptionsResult.Success;

        var errors = new List<string>();
        var rpId = options.RelyingPartyId;

        if (string.IsNullOrWhiteSpace(options.RelyingPartyName))
            errors.Add("AuthStack passkey RelyingPartyName must not be empty — the browser shows it in the passkey prompt.");

        if (rpId.Contains("://") || rpId.Contains('/') || rpId.Contains(':'))
            errors.Add($"AuthStack passkey RelyingPartyId '{rpId}' must be a bare domain such as \"example.com\", with no scheme, port or path.");

        if (options.ChallengeTtlMinutes <= 0)
            errors.Add("AuthStack passkey ChallengeTtlMinutes must be greater than zero.");

        // Asks the container rather than reading Providers, as BackendUrlValidator does, so a provider
        // the app registers itself counts too.
        if (!magicLinkOptions.Value.IsConfigured && !services.IsService(typeof(IAuthStackOAuthProvider)))
            errors.Add(
                "AuthStack passkey needs another sign-in method beside it: add a magic-link entry, or an " +
                "OAuth or OIDC provider, under AuthStack:Providers. A person signs in with that method " +
                "first, which proves their address, then adds a passkey.");

        var origins = options.ResolveOrigins(authOptions.Value);
        if (origins.Count == 0)
            errors.Add(
                "AuthStack passkey has no origin to accept ceremonies from. Set Origins, or " +
                "AuthStackOptions.FrontendUrl or BackendUrl, or Sites.");

        // WebAuthn only lets a page use an RP ID equal to its own host or a parent of it. The origins'
        // hosts are in their ASCII form, so the RP ID is compared in that form too, however it is written.
        var rpHost = Uri.TryCreate("https://" + rpId, UriKind.Absolute, out var rp) ? rp.IdnHost : rpId;
        foreach (var origin in origins)
        {
            var host = new Uri(origin).IdnHost;
            if (!host.Equals(rpHost, StringComparison.OrdinalIgnoreCase)
                && !host.EndsWith("." + rpHost, StringComparison.OrdinalIgnoreCase))
                errors.Add(
                    $"AuthStack passkey origin '{origin}' is not on RelyingPartyId '{rpId}'. The " +
                    "browser refuses a ceremony whose RP ID is not the page's host or a parent of it.");
        }

        return errors.Count > 0
            ? ValidateOptionsResult.Fail(errors)
            : ValidateOptionsResult.Success;
    }
}
