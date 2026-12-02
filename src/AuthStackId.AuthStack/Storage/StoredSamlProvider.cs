namespace AuthStackId.AuthStack.Storage;

/// <summary>A SAML identity provider added in the admin area and kept in an
/// <see cref="IAuthStackSamlProviderStore"/>: the fields of a SAML entry in the settings but the three that
/// belong to the app (its entity ID, and its signing certificate and key, from <c>AuthStack:Saml</c>), with
/// a display name, an on/off switch, and who created and last changed it.</summary>
/// <remarks>
/// Nothing in it is secret: the IdP's metadata URL, entity ID, sign-in URL and certificate are public. Its
/// <see cref="Version"/> moves on with every change, so an app instance rebuilds the provider only after an
/// edit, and a change made on an older version than the stored one is refused.
/// </remarks>
public sealed record StoredSamlProvider
{
    /// <summary>The provider's id: lower-case letters, digits and hyphens, a path segment of its routes.
    /// Never changes.</summary>
    public required string Id { get; init; }

    /// <summary>The name the admin area shows, such as the customer's.</summary>
    public required string Name { get; init; }

    /// <summary>Whether people sign in with it. A provider that is off refuses sign-in as an unknown one
    /// and isn't found by its domain; its setup and its record of attempts stay.</summary>
    public bool Enabled { get; init; } = true;

    /// <summary>Starts at 1 and moves on by one with each change. The store sets it.</summary>
    public long Version { get; init; }

    /// <summary>The IdP's metadata URL. Either this or all of <see cref="IdpEntityId"/>, <see cref="SsoUrl"/>
    /// and <see cref="IdpCertificate"/>.</summary>
    public string? MetadataUrl { get; init; }

    /// <summary>The IdP's entity ID, for an IdP set up without a metadata URL.</summary>
    public string? IdpEntityId { get; init; }

    /// <summary>The IdP's sign-in URL, for an IdP set up without a metadata URL.</summary>
    public string? SsoUrl { get; init; }

    /// <summary>The IdP's signing certificate, PEM or base64 DER, for an IdP set up without a metadata URL.</summary>
    public string? IdpCertificate { get; init; }

    /// <summary>The address domains this IdP may sign in, lower case. No other SAML provider lists any of them.</summary>
    public IReadOnlyList<string> EmailDomains { get; init; } = [];

    /// <summary>The NameID format asked for: <c>emailAddress</c> or <c>persistent</c>.</summary>
    public string NameIdFormat { get; init; } = "emailAddress";

    /// <summary>Signs the AuthnRequest with the app's certificate and key from <c>AuthStack:Saml</c>.</summary>
    public bool SignRequests { get; init; }

    /// <summary>Asks the IdP to prompt again even when the person has a session there.</summary>
    public bool ForceAuthn { get; init; }

    /// <summary>How long the IdP's metadata is kept before it is fetched again, in hours.</summary>
    public double MetadataRefreshIntervalHours { get; init; } = 12;

    /// <summary>The timeout of each request to the IdP, in seconds.</summary>
    public int HttpTimeoutSeconds { get; init; } = 60;

    /// <summary>The admin who added it: their address, or their user id when the token named none.</summary>
    public required string CreatedBy { get; init; }

    /// <summary>When it was added, ISO-8601.</summary>
    public required string CreatedAt { get; init; }

    /// <summary>The admin who last changed it.</summary>
    public required string UpdatedBy { get; init; }

    /// <summary>When it was last changed, ISO-8601.</summary>
    public required string UpdatedAt { get; init; }
}
