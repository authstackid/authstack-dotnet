using AuthStackId.AuthStack.Exceptions;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>
/// Which verification bases a provider may be configured to accept, and which it is able to
/// produce at all.
/// </summary>
/// <remarks>
/// Startup validation and the sign-in path read this same table, so the configuration the boot
/// check accepts is exactly the one sign-in enforces. Splitting them is how a policy setting ends
/// up meaning one thing at boot and another at runtime.
/// </remarks>
public static class EmailTrustPolicy
{
    private const string MicrosoftId = "microsoft";
    private const string GitHubId    = "github";

    private static readonly EmailVerification[] MicrosoftBases =
        [EmailVerification.DomainOwnerVerified, EmailVerification.TenantRestricted];

    private static readonly EmailVerification[] GitHubBases = [EmailVerification.VerifiedByApi];

    private static readonly EmailVerification[] ClaimBases = [EmailVerification.VerifiedClaim];

    private static readonly EmailVerification[] SamlBases = [EmailVerification.IdpAsserted];

    /// <summary>The bases this provider is able to produce.</summary>
    /// <remarks>
    /// A configured value outside this set is a mistake rather than a policy choice — the provider
    /// would never emit it, so the entry would refuse everyone.
    /// </remarks>
    /// <param name="providerId">The provider's configuration key: <c>google</c>, <c>microsoft</c>,
    /// <c>github</c>, or the integrator's own id for a generic OIDC or SAML provider.</param>
    /// <param name="entry">The provider's configuration entry, whose type tells a SAML provider from
    /// the others: its id is the integrator's own and says nothing. Null for a provider with none.</param>
    /// <returns>Every basis the named provider can prove an address by.</returns>
    public static IReadOnlyList<EmailVerification> Producible(string providerId, ProviderEntry? entry = null)
    {
        ArgumentNullException.ThrowIfNull(providerId);
        if (entry?.IsSaml == true)
            return SamlBases;
        return providerId.ToLowerInvariant() switch
        {
            MicrosoftId => MicrosoftBases,
            GitHubId    => GitHubBases,
            // Google and every generic OIDC provider prove the address the same way.
            _           => ClaimBases
        };
    }

    /// <summary>What applies when <see cref="ProviderEntry.EmailTrust"/> is not set.</summary>
    /// <remarks>
    /// Every provider defaults to the strictest thing it can do, except Microsoft, which has none.
    /// Microsoft's safe choice depends on which population the integrator intends to serve —
    /// personal accounts, one named tenant, or any tenant that can prove it owns the domain — and
    /// that is a product decision rather than something to inherit. The empty set returned here is
    /// what makes <see cref="AuthStackOptionsValidator"/> refuse to start until it is stated.
    /// </remarks>
    /// <param name="providerId">The provider's configuration key.</param>
    /// <param name="entry">The provider's configuration entry, or null for a provider with none.</param>
    /// <returns>The default set, empty when the provider has no safe default.</returns>
    public static IReadOnlyList<EmailVerification> Default(string providerId, ProviderEntry? entry = null)
    {
        ArgumentNullException.ThrowIfNull(providerId);
        return entry?.IsSaml != true && providerId.Equals(MicrosoftId, StringComparison.OrdinalIgnoreCase)
            ? []
            : Producible(providerId, entry);
    }

    /// <summary>The bases this entry permits: the configured set, or the default when none is set.</summary>
    /// <param name="providerId">The provider's configuration key.</param>
    /// <param name="entry">The provider's configuration entry.</param>
    /// <returns>The permitted set. An explicitly empty configured set stays empty.</returns>
    public static IReadOnlyList<EmailVerification> Resolve(string providerId, ProviderEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return entry.EmailTrust ?? Default(providerId, entry);
    }

    /// <summary>Refuses a sign-in whose verification basis this deployment does not accept.</summary>
    /// <remarks>
    /// A provider the app registered in DI states a policy only when its entry sets
    /// <see cref="ProviderEntry.EmailTrust"/>: with no entry, or with one AuthStack builds no
    /// provider from and that sets none, nothing is narrowed for it. That is not a way around
    /// verification: the basis still had to be produced, because
    /// <see cref="Providers.AuthStackUserInfo"/> cannot be constructed without one.
    /// </remarks>
    /// <param name="providerId">The provider that proved the address.</param>
    /// <param name="options">The bound AuthStack options holding the provider entries.</param>
    /// <param name="provenBy">The basis the provider actually established.</param>
    /// <exception cref="EmailVerificationException">The basis is outside the configured set.</exception>
    public static void Enforce(string providerId, AuthStackOptions options, EmailVerification provenBy)
    {
        ArgumentNullException.ThrowIfNull(providerId);
        ArgumentNullException.ThrowIfNull(options);

        if (!options.Providers.TryGetValue(providerId, out var entry))
            return;

        // An entry AuthStack builds nothing from holds the settings of the app's own provider. The
        // defaults are those of AuthStack's providers, so only a set the entry states narrows it.
        if (entry.EmailTrust is null && !AuthStackOptionsValidator.IsRegisteredProvider(providerId, entry))
            return;

        var permitted = Resolve(providerId, entry);
        if (permitted.Contains(provenBy))
            return;

        throw new EmailVerificationException(
            providerId,
            $"the address was proven by {provenBy}, which is outside the configured EmailTrust set " +
            $"[{string.Join(", ", permitted)}]");
    }
}
