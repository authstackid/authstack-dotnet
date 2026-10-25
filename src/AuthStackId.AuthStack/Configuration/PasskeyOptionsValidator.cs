using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>Refuses a passkey configuration no ceremony could pass, at startup rather than at the
/// first sign-in: the browser enforces the same origin rules and would only say "not allowed".</summary>
internal sealed class PasskeyOptionsValidator(IOptions<AuthStackOptions> authOptions) : IValidateOptions<PasskeyOptions>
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

        options.CodeSendLimit.AddErrors("passkey CodeSendLimit", errors);

        var origins = options.ResolveOrigins(authOptions.Value);
        if (origins.Count == 0)
            errors.Add(
                "AuthStack passkey has no origin to accept ceremonies from. Set Origins, or " +
                "AuthStackOptions.FrontendUrl or BackendUrl.");

        // WebAuthn only lets a page use an RP ID equal to its own host or a parent of it.
        foreach (var origin in origins)
        {
            var host = new Uri(origin).Host;
            if (!host.Equals(rpId, StringComparison.OrdinalIgnoreCase)
                && !host.EndsWith("." + rpId, StringComparison.OrdinalIgnoreCase))
                errors.Add(
                    $"AuthStack passkey origin '{origin}' is not on RelyingPartyId '{rpId}'. The " +
                    "browser refuses a ceremony whose RP ID is not the page's host or a parent of it.");
        }

        return errors.Count > 0
            ? ValidateOptionsResult.Fail(errors)
            : ValidateOptionsResult.Success;
    }
}
