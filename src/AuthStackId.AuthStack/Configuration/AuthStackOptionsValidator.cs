using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Configuration;

public sealed class AuthStackOptionsValidator : IValidateOptions<AuthStackOptions>
{
    public ValidateOptionsResult Validate(string? name, AuthStackOptions options)
    {
        var errors = new List<string>();

        if (string.IsNullOrWhiteSpace(options.JwtSecret) || options.JwtSecret.Length < 32)
            errors.Add(
                "AuthStackOptions.JwtSecret must be at least 32 characters. " +
                "Use a strong random value — never a human-readable passphrase.");

        if (string.IsNullOrWhiteSpace(options.JwtIssuer))
            errors.Add("AuthStackOptions.JwtIssuer must not be empty.");

        if (options.SessionIdleMinutes <= 0)
            errors.Add("AuthStackOptions.SessionIdleMinutes must be greater than zero.");

        if (options.SessionAbsoluteMinutes.HasValue && options.SessionAbsoluteMinutes.Value <= 0)
            errors.Add("AuthStackOptions.SessionAbsoluteMinutes must be greater than zero when set.");

        // Absolute cap shorter than the idle window makes the idle setting unreachable —
        // the absolute always fires first. Warn early so the misconfiguration is caught at startup.
        if (options.SessionAbsoluteMinutes.HasValue &&
            options.SessionAbsoluteMinutes.Value < options.SessionIdleMinutes)
            errors.Add(
                "AuthStackOptions.SessionAbsoluteMinutes is shorter than SessionIdleMinutes. " +
                "The absolute cap will always fire first, making the idle setting have no effect.");

        // At least one explicit base URL is required to prevent open redirect via a
        // spoofed Host header.  Without this, BuildFrontendBase would fall back to
        // request.Host which an attacker can control.
        if (string.IsNullOrWhiteSpace(options.FrontendUrl) && string.IsNullOrWhiteSpace(options.BackendUrl))
            errors.Add(
                "Either AuthStackOptions.FrontendUrl or AuthStackOptions.BackendUrl must be configured. " +
                "Without an explicit base URL the callback redirect falls back to the incoming " +
                "Host header, which is spoofable and can lead to an open-redirect vulnerability.");

        return errors.Count > 0
            ? ValidateOptionsResult.Fail(errors)
            : ValidateOptionsResult.Success;
    }
}
