using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Exceptions;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Tests.Configuration;

public class EmailTrustPolicyTests
{
    private static AuthStackOptions With(string id, ProviderEntry entry) =>
        new() { Providers = { [id] = entry } };

    private static ProviderEntry Configured(EmailVerification[]? trust = null, string? tenant = null) =>
        new()
        {
            Type = "oidc",
            ClientId = "client-id",
            ClientSecret = "client-secret",
            Tenant = tenant,
            EmailTrust = trust
        };

    [Theory]
    [InlineData("google",    EmailVerification.VerifiedClaim)]
    [InlineData("okta",      EmailVerification.VerifiedClaim)]
    [InlineData("github",    EmailVerification.VerifiedByApi)]
    public void Defaults_to_the_strictest_basis_the_provider_can_produce(
        string providerId, EmailVerification expected)
    {
        Assert.Equal([expected], EmailTrustPolicy.Default(providerId));
    }

    [Fact]
    public void Microsoft_has_no_default_because_the_safe_choice_depends_on_the_population()
    {
        Assert.Empty(EmailTrustPolicy.Default("microsoft"));
    }

    [Fact]
    public void Microsoft_can_produce_both_of_its_own_bases()
    {
        Assert.Equal(
            [EmailVerification.DomainOwnerVerified, EmailVerification.TenantRestricted],
            EmailTrustPolicy.Producible("microsoft"));
    }

    [Fact]
    public void Resolve_keeps_an_explicitly_empty_set_rather_than_falling_back_to_the_default()
    {
        Assert.Empty(EmailTrustPolicy.Resolve("google", Configured(trust: [])));
    }

    [Fact]
    public void Accepts_a_basis_the_configuration_permits()
    {
        var options = With("google", Configured(trust: [EmailVerification.VerifiedClaim]));

        EmailTrustPolicy.Enforce("google", options, EmailVerification.VerifiedClaim);
    }

    [Fact]
    public void Refuses_a_basis_outside_the_configured_set()
    {
        // An integrator serving organizational accounts only: a personal Microsoft account resolves
        // to TenantRestricted, which this deployment does not accept.
        var options = With("microsoft",
            Configured(trust: [EmailVerification.DomainOwnerVerified], tenant: "common"));

        var ex = Assert.Throws<EmailVerificationException>(() =>
            EmailTrustPolicy.Enforce("microsoft", options, EmailVerification.TenantRestricted));

        Assert.Equal("microsoft", ex.Provider);
        Assert.Contains("TenantRestricted", ex.Reason);
    }

    [Fact]
    public void Accepts_a_provider_that_has_no_configuration_entry()
    {
        // Registered directly in DI, so it states no policy and nothing is narrowed for it. The
        // basis still had to be produced — AuthStackUserInfo cannot be built without one.
        EmailTrustPolicy.Enforce("test", new AuthStackOptions(), EmailVerification.VerifiedClaim);
    }

    [Fact]
    public void Accepts_an_app_s_own_provider_whose_entry_sets_no_trust()
    {
        // AuthStack builds nothing from this entry: it holds the credentials the app's provider reads.
        var options = With("discord",
            new ProviderEntry { ClientId = "client-id", ClientSecret = "client-secret" });

        EmailTrustPolicy.Enforce("discord", options, EmailVerification.VerifiedByApi);
    }

    [Fact]
    public void Holds_an_app_s_own_provider_to_the_trust_its_entry_sets()
    {
        var options = With("discord", new ProviderEntry
        {
            ClientId = "client-id",
            ClientSecret = "client-secret",
            EmailTrust = [EmailVerification.VerifiedClaim]
        });

        Assert.Throws<EmailVerificationException>(() =>
            EmailTrustPolicy.Enforce("discord", options, EmailVerification.VerifiedByApi));
    }

    [Fact]
    public void Holds_an_oidc_entry_that_sets_no_trust_to_its_default()
    {
        var options = With("okta", Configured());

        Assert.Throws<EmailVerificationException>(() =>
            EmailTrustPolicy.Enforce("okta", options, EmailVerification.VerifiedByApi));
    }

    [Fact]
    public void A_saml_entry_produces_and_defaults_to_the_idp_asserted_basis()
    {
        var saml = new ProviderEntry { Type = "saml" };

        Assert.Equal([EmailVerification.IdpAsserted], EmailTrustPolicy.Producible("acme", saml));
        Assert.Equal([EmailVerification.IdpAsserted], EmailTrustPolicy.Default("acme", saml));
        Assert.Equal([EmailVerification.IdpAsserted], EmailTrustPolicy.Resolve("acme", saml));
    }

    [Fact]
    public void A_saml_entry_is_known_by_its_type_whatever_its_id()
    {
        // An integrator's SAML id may be any name, a built-in provider's among them.
        Assert.Equal([EmailVerification.IdpAsserted], EmailTrustPolicy.Default("microsoft", new ProviderEntry { Type = "SAML" }));
    }

    [Fact]
    public void Enforce_accepts_a_saml_sign_in_and_refuses_another_basis_for_it()
    {
        var options = With("acme", new ProviderEntry { Type = "saml" });

        EmailTrustPolicy.Enforce("acme", options, EmailVerification.IdpAsserted);
        Assert.Throws<EmailVerificationException>(() =>
            EmailTrustPolicy.Enforce("acme", options, EmailVerification.VerifiedClaim));
    }
}
