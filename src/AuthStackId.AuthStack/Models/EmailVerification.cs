namespace AuthStackId.AuthStack.Models;

/// <summary>
/// How an identity provider proved that an email address belongs to the person signing in.
/// </summary>
/// <remarks>
/// AuthStack treats the email address as the user's identity, so an address only becomes an
/// identity once a provider has proven it verified. Every
/// <see cref="Providers.AuthStackUserInfo"/> must state which basis applies. There is deliberately
/// no "unverified" member and no default value, so a new provider cannot be written without
/// answering the question, and a reviewer sees the answer in the diff.
/// </remarks>
public enum EmailVerification
{
    /// <summary>The provider asserted <c>email_verified: true</c> in a validated id_token.</summary>
    VerifiedClaim,

    /// <summary>
    /// Microsoft asserted <c>xms_edov: true</c> — the tenant provably owns the address's domain.
    /// </summary>
    DomainOwnerVerified,

    /// <summary>
    /// The provider confirmed the address out of band through its own API rather than in a token:
    /// GitHub's <c>/user/emails</c>, filtered to the primary verified entry.
    /// </summary>
    VerifiedByApi,

    /// <summary>
    /// Sign-in is restricted to an audience whose addresses a trusted party guarantees: Microsoft's
    /// consumer tenant, which verifies an address at account creation, or a single named Entra
    /// tenant whose administrator we have a relationship with.
    /// </summary>
    /// <remarks>
    /// Never valid for <c>common</c> or <c>organizations</c> on their own, which admit tenants we
    /// know nothing about. Microsoft on <c>common</c> is the one exception, because it establishes
    /// the restriction per token from the <c>tid</c> claim rather than from configuration.
    /// </remarks>
    TenantRestricted,

    /// <summary>
    /// A SAML identity provider the integrator configured stated the address in a signed assertion,
    /// and the address is in one of the domains its entry lists (<c>EmailDomains</c>).
    /// </summary>
    /// <remarks>
    /// The IdP proves nothing about the address: it states it, as the directory of the company that
    /// runs it. The domains are what keep one company's IdP from signing in as another's people, since
    /// an account is found by its address. Only SAML entries produce it.
    /// </remarks>
    IdpAsserted,
}
