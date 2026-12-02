namespace AuthStackId.AuthStack.Configuration;

/// <summary>What every SAML provider of the app shares, in <c>AuthStack:Saml</c>: the app's entity ID, and
/// its signing certificate and key. The SAML providers added in the admin area take them from here, and a
/// SAML entry in <see cref="AuthStackOptions.Providers"/> takes each one it doesn't set itself.</summary>
/// <remarks>
/// Nothing about one IdP is secret, so a provider can be kept in a store and edited in the admin area. The
/// signing key is the one secret of a SAML setup, and it belongs to the app, so it stays in the settings.
/// </remarks>
public class SamlOptions
{
    /// <summary>The URI that names the app to every IdP, such as <c>https://app.example.com</c>. Required
    /// before a provider can be added in the admin area. It must be exactly what each IdP's admin entered
    /// (Okta: Audience URI; Entra: Identifier).</summary>
    public string? SpEntityId { get; set; }

    /// <summary>The app's signing certificate, PEM, for the providers that sign requests. Listed in their
    /// SP metadata.</summary>
    public string? SpCertificate { get; set; }

    /// <summary>The private key of <see cref="SpCertificate"/>, PEM (PKCS#8 or PKCS#1). A secret.</summary>
    public string? SpPrivateKey { get; set; }

    /// <summary>Whether the app has a signing certificate and its key set.</summary>
    internal bool HasSigningPair =>
        !string.IsNullOrWhiteSpace(SpCertificate) && !string.IsNullOrWhiteSpace(SpPrivateKey);
}
