namespace AuthStackId.AuthStack.Storage;

/// <summary>One SAML sign-in attempt: the request the app sent from <c>/saml/{provider}/login</c>, and the
/// IdP's answer at <c>/saml/{provider}/callback</c> once it comes. An answer that matches no request kept
/// in the record, such as a tile click in the IdP's dashboard, is an attempt of its own, with no start.</summary>
/// <remarks>
/// It holds what the checks compare, never what the IdP said about the person: no assertion XML, no
/// attribute value, no NameID value, no token or cookie. See <see cref="SamlFacts"/>.
/// </remarks>
/// <param name="Id">The AuthnRequest's id, or for an answer with no start an id made for it: an underscore,
/// three digits of the attempt's slot in the provider's ring, then a random token. Its reference is the 8
/// characters after the underscore.</param>
/// <param name="Provider">The SAML provider's id.</param>
/// <param name="CallbackUrl">The callback the request named, or that the answer was posted to: the site's
/// assertion consumer service URL.</param>
/// <param name="StartedAt">When the request was sent, ISO-8601; null for an answer with no start.</param>
/// <param name="Answer">The IdP's answer; null while none has come.</param>
public sealed record SamlAttempt(
    string Id,
    string Provider,
    string CallbackUrl,
    string? StartedAt,
    SamlAnswer? Answer);

/// <summary>How a SAML attempt ended at the callback.</summary>
/// <param name="At">When the answer came, ISO-8601.</param>
/// <param name="Outcome"><c>signed_in</c>, <c>registration</c> (a new person sent to register),
/// <c>restarted</c> (an unrequested response restarted as a sign-in from the app),
/// <c>metadata_unavailable</c>, or the error code the browser was sent back with.</param>
/// <param name="Reason">For <c>provider_setup_error</c>, the check that failed.</param>
/// <param name="Facts">What the IdP sent beside what the app expected.</param>
public sealed record SamlAnswer(string At, string Outcome, string? Reason, SamlFacts Facts);

/// <summary>What a SAML response said beside what the app expected, read whether or not its checks passed,
/// so the record can tell which check failed and why. Each is null, or empty, when the response didn't
/// get that far or didn't carry it.</summary>
public sealed record SamlFacts
{
    /// <summary>The <c>InResponseTo</c> the response named, signed or not.</summary>
    public string? RequestId { get; init; }

    /// <summary>The assertion's issuer, or the response's when there is no assertion.</summary>
    public string? Issuer { get; init; }

    /// <summary>The IdP entity ID the app trusts.</summary>
    public string? ExpectedIssuer { get; init; }

    /// <summary>The audiences the assertion names.</summary>
    public IReadOnlyList<string> Audiences { get; init; } = [];

    /// <summary>The app's SP entity ID, the audience it expects.</summary>
    public string? ExpectedAudience { get; init; }

    /// <summary>The response's <c>Destination</c>.</summary>
    public string? Destination { get; init; }

    /// <summary>The bearer confirmation's <c>Recipient</c>.</summary>
    public string? Recipient { get; init; }

    /// <summary>The status code, without its URN prefix: <c>Success</c>, <c>Responder</c>.</summary>
    public string? Status { get; init; }

    /// <summary>The second-level status code, without its URN prefix: <c>RequestDenied</c>.</summary>
    public string? SubStatus { get; init; }

    /// <summary>The IdP's status message.</summary>
    public string? StatusMessage { get; init; }

    /// <summary>Whether the assertion came encrypted, which AuthStack doesn't read.</summary>
    public bool Encrypted { get; init; }

    /// <summary>What carries a signature: <c>response</c>, <c>assertion</c>, <c>both</c> or
    /// <c>neither</c>.</summary>
    public string? Signed { get; init; }

    /// <summary>The certificate in the signature's KeyInfo, when it carries one.</summary>
    public SamlCertificateFact? SigningCertificate { get; init; }

    /// <summary>The certificates the app trusted when the answer came.</summary>
    public IReadOnlyList<SamlCertificateFact> TrustedCertificates { get; init; } = [];

    /// <summary>The assertion's <c>NotBefore</c>, as sent.</summary>
    public string? NotBefore { get; init; }

    /// <summary>The earliest <c>NotOnOrAfter</c> of the assertion's conditions and its bearer
    /// confirmation, as sent.</summary>
    public string? NotOnOrAfter { get; init; }

    /// <summary>The NameID's format URI.</summary>
    public string? NameIdFormat { get; init; }

    /// <summary>The names of the attributes sent, never their values.</summary>
    public IReadOnlyList<string> AttributeNames { get; init; } = [];

    /// <summary>The domain of the person's address, when there is one.</summary>
    public string? EmailDomain { get; init; }

    /// <summary>The account the sign-in reached.</summary>
    public string? UserId { get; init; }
}

/// <summary>A certificate as the record keeps it: enough to tell one from another and see its dates.</summary>
/// <param name="Thumbprint">Its SHA-1 thumbprint in hex, as IdPs show it.</param>
/// <param name="NotBefore">The start of its validity, ISO-8601.</param>
/// <param name="NotAfter">The end of its validity, ISO-8601.</param>
public sealed record SamlCertificateFact(string Thumbprint, string NotBefore, string NotAfter);
