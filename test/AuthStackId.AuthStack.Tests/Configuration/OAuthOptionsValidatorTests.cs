using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Configuration;

public class AuthStackOptionsValidatorTests
{
    [Fact]
    public void Validate_JwtSecretTooShort_Fails()
    {
        var validator = new AuthStackOptionsValidator();
        var options = new AuthStackOptions
        {
            JwtSecret = "short", // Less than 32 chars
            JwtIssuer = "test-issuer",
            FrontendUrl = "https://example.com"
        };

        var result = validator.Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Single(result.Failures!);
        Assert.Contains("JwtSecret must be at least 32 characters", result.Failures!.First());
    }

    [Fact]
    public void Validate_JwtIssuerEmpty_Fails()
    {
        var validator = new AuthStackOptionsValidator();
        var options = new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "", // Empty
            FrontendUrl = "https://example.com"
        };

        var result = validator.Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Single(result.Failures!);
        Assert.Contains("JwtIssuer must not be empty", result.Failures!.First());
    }

    [Fact]
    public void Validate_BothUrlsMissing_Fails()
    {
        var validator = new AuthStackOptionsValidator();
        var options = new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            FrontendUrl = "", // Empty
            BackendUrl = "" // Empty
        };

        var result = validator.Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Single(result.Failures!);
        Assert.Contains("Either AuthStackOptions.FrontendUrl or AuthStackOptions.BackendUrl must be configured", result.Failures!.First());
    }

    [Fact]
    public void Validate_ValidOptions_Succeeds()
    {
        var validator = new AuthStackOptionsValidator();
        var options = new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            FrontendUrl = "https://app.example.com",
            BackendUrl = "https://api.example.com"
        };

        var result = validator.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_FrontendUrlOnly_Succeeds()
    {
        var validator = new AuthStackOptionsValidator();
        var options = new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            FrontendUrl = "https://app.example.com",
            BackendUrl = ""
        };

        var result = validator.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_BackendUrlOnly_Succeeds()
    {
        var validator = new AuthStackOptionsValidator();
        var options = new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            FrontendUrl = "",
            BackendUrl = "https://api.example.com"
        };

        var result = validator.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    // ── Email trust policy ────────────────────────────────────────────────────

    private static ValidateOptionsResult ValidateWith(string id, ProviderEntry entry) =>
        new AuthStackOptionsValidator().Validate(null, new AuthStackOptions
        {
            JwtSecret = "test-secret-must-be-at-least-32-chars!!",
            JwtIssuer = "test-issuer",
            FrontendUrl = "https://app.example.com",
            Providers = { [id] = entry }
        });

    private static ProviderEntry Credentialed(string type = "oidc") =>
        new() { Type = type, ClientId = "client-id", ClientSecret = "client-secret" };

    [Fact]
    public void Refuses_to_boot_when_microsoft_states_no_email_trust()
    {
        var entry = Credentialed();
        entry.Tenant = "common";

        var result = ValidateWith("microsoft", entry);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("must set EmailTrust"));
    }

    [Fact]
    public void Refuses_to_boot_when_microsoft_states_no_tenant()
    {
        // An omitted Tenant resolves to "common" — every Entra tenant — while the configuration
        // file reads as saying nothing at all.
        var entry = Credentialed();
        entry.EmailTrust = [EmailVerification.TenantRestricted];

        var result = ValidateWith("microsoft", entry);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("must set Tenant explicitly"));
    }

    [Fact]
    public void Refuses_to_boot_on_a_basis_the_provider_cannot_produce()
    {
        var entry = Credentialed(type: "oauth");
        entry.EmailTrust = [EmailVerification.DomainOwnerVerified];

        var result = ValidateWith("google", entry);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("which it cannot produce"));
    }

    [Fact]
    public void Refuses_to_boot_on_an_empty_email_trust_set()
    {
        var entry = Credentialed(type: "oauth");
        entry.EmailTrust = [];

        var result = ValidateWith("github", entry);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("empty EmailTrust set"));
    }

    [Fact]
    public void Refuses_to_boot_on_tenant_restricted_under_organizations()
    {
        // "organizations" excludes the consumer tenant and names no single tenant, so nothing can
        // ever establish the restriction.
        var entry = Credentialed();
        entry.Tenant = "organizations";
        entry.EmailTrust = [EmailVerification.DomainOwnerVerified, EmailVerification.TenantRestricted];

        var result = ValidateWith("microsoft", entry);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("restricts nothing this code can verify"));
    }

    [Fact]
    public void Allows_tenant_restricted_under_common_because_microsoft_checks_the_tid_per_token()
    {
        // The one permitted exception: the restriction is established per token from the tid claim
        // rather than by configuration, which is what lets one entry serve both populations.
        var entry = Credentialed();
        entry.Tenant = "common";
        entry.EmailTrust = [EmailVerification.DomainOwnerVerified, EmailVerification.TenantRestricted];

        Assert.True(ValidateWith("microsoft", entry).Succeeded);
    }

    [Fact]
    public void Allows_a_provider_that_states_no_email_trust_and_has_a_safe_default()
    {
        Assert.True(ValidateWith("google", Credentialed(type: "oauth")).Succeeded);
    }

    [Fact]
    public void Ignores_a_provider_with_no_credentials_because_it_is_never_registered()
    {
        // Microsoft with no ClientId never becomes a provider, so its policy never takes effect —
        // refusing to boot over it would block every deployment that leaves the block in place.
        Assert.True(ValidateWith("microsoft", new ProviderEntry { Type = "oidc" }).Succeeded);
    }

    [Fact]
    public void Ignores_the_magic_link_entry_which_is_not_an_oauth_provider()
    {
        // Clicking a single-use token delivered to the address is the proof, so no
        // EmailVerification applies and the entry has no policy to state.
        var entry = Credentialed(type: "magic-link");

        Assert.True(ValidateWith("magic-link", entry).Succeeded);
    }
}
