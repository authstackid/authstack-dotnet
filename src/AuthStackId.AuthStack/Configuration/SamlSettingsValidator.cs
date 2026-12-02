using System.Text.RegularExpressions;
using AuthStackId.AuthStack.Saml;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>The startup checks of a SAML entry in <see cref="AuthStackOptions.Providers"/>, each naming
/// the setting to fix. <see cref="AuthStackOptionsValidator"/> runs them for every entry of type
/// <c>saml</c>.</summary>
/// <remarks>
/// A SAML setup is two systems typed in apart, and a mistake in it otherwise shows only at the first
/// sign-in, as a refused assertion. What can be known without the IdP is checked here. The IdP's
/// metadata is fetched at the first sign-in instead, so a network problem doesn't stop the app.
/// </remarks>
internal static partial class SamlSettingsValidator
{
    /// <summary>The NameID formats an entry may ask for. A transient NameID changes at every sign-in,
    /// so it is not one of them.</summary>
    internal static readonly string[] NameIdFormats = ["emailAddress", "persistent"];

    /// <summary>Refuses what in a SAML entry no sign-in could work with.</summary>
    /// <param name="id">The entry's key, which is also its id in the routes.</param>
    /// <param name="entry">The entry, of type <c>saml</c>.</param>
    /// <returns>One message per refusal; empty when the entry is usable.</returns>
    internal static IEnumerable<string> Validate(string id, ProviderEntry entry)
    {
        var setting = $"AuthStack:Providers:{id}";

        // The id is a path segment of the routes and of the CSRF cookie's path, and the admin area will
        // keep its own providers under the same rule.
        if (!SlugPattern().IsMatch(id))
            yield return
                $"AuthStack SAML provider '{id}' needs an id of lower-case letters, digits and hyphens, such " +
                "as 'acme': it is a path segment of the provider's sign-in, callback and metadata routes.";

        if (string.IsNullOrWhiteSpace(entry.SpEntityId))
            yield return
                $"{setting}:SpEntityId must be set: the URI that names the app to the IdP, such as " +
                "https://app.example.com. It must be exactly what the IdP's admin entered (Okta: Audience " +
                "URI; Entra: Identifier).";

        foreach (var error in ValidateIdp(setting, entry))
            yield return error;

        foreach (var error in ValidateEmailDomains(setting, entry.EmailDomains))
            yield return error;

        if (!NameIdFormats.Contains(entry.NameIdFormat, StringComparer.OrdinalIgnoreCase))
            yield return
                $"{setting}:NameIdFormat is '{entry.NameIdFormat}'. It must be 'emailAddress' or 'persistent': " +
                "a transient NameID changes at every sign-in, so it can't name an account.";

        if (entry.SignRequests && !CanSign(entry))
            yield return
                $"{setting}:SignRequests is on, so {setting}:SpCertificate and {setting}:SpPrivateKey must be " +
                "the app's signing certificate and its private key, both PEM, belonging together. The docs " +
                "give the openssl command that makes them.";

        if (entry.MetadataRefreshIntervalHours <= 0)
            yield return
                $"{setting}:MetadataRefreshIntervalHours must be greater than zero: it is how long the IdP's " +
                "metadata is kept before it is fetched again.";
    }

    /// <summary>Where the IdP's entity ID, sign-in URL and certificate come from: its metadata URL, or
    /// the three settings for an IdP without one, not both.</summary>
    private static IEnumerable<string> ValidateIdp(string setting, ProviderEntry entry)
    {
        var manual = new[] { entry.IdpEntityId, entry.SsoUrl, entry.IdpCertificate };

        if (entry.MetadataUrl is { } metadataUrl && !string.IsNullOrWhiteSpace(metadataUrl))
        {
            if (manual.Any(value => !string.IsNullOrWhiteSpace(value)))
                yield return
                    $"{setting} sets MetadataUrl together with IdpEntityId, SsoUrl or IdpCertificate. Set " +
                    "MetadataUrl, from which all three are read, or the three for an IdP without a metadata " +
                    "URL, not both.";
            if (!IsFetchableUrl(metadataUrl))
                yield return
                    $"{setting}:MetadataUrl '{entry.MetadataUrl}' must be an absolute https URL, or http on " +
                    "this machine: the IdP's signing certificate is read from it.";
            yield break;
        }

        if (manual.All(string.IsNullOrWhiteSpace))
        {
            yield return
                $"{setting} needs the IdP's metadata: set MetadataUrl to the IdP's metadata URL, or for an " +
                "IdP without one, IdpEntityId, SsoUrl and IdpCertificate.";
            yield break;
        }

        if (string.IsNullOrWhiteSpace(entry.IdpEntityId))
            yield return $"{setting}:IdpEntityId must be set to the IdP's entity ID, its issuer, when MetadataUrl isn't.";

        if (string.IsNullOrWhiteSpace(entry.SsoUrl))
            yield return $"{setting}:SsoUrl must be set to the IdP's sign-in URL when MetadataUrl isn't.";
        else if (!IsFetchableUrl(entry.SsoUrl))
            yield return
                $"{setting}:SsoUrl '{entry.SsoUrl}' must be an absolute https URL, or http on this machine.";

        if (string.IsNullOrWhiteSpace(entry.IdpCertificate))
            yield return $"{setting}:IdpCertificate must be set to the IdP's signing certificate when MetadataUrl isn't.";
        else if (!CanRead(entry.IdpCertificate))
            yield return
                $"{setting}:IdpCertificate can't be read as a certificate. Paste it as PEM, with its " +
                "-----BEGIN CERTIFICATE----- line, or as the base64 the IdP shows.";
    }

    private static IEnumerable<string> ValidateEmailDomains(string setting, string[]? domains)
    {
        if (domains is null || domains.Length == 0 || domains.All(string.IsNullOrWhiteSpace))
        {
            yield return
                $"{setting}:EmailDomains must list the address domains this IdP may sign in, such as " +
                "[\"acme.com\"]. An account is found by its address, so without them one company's IdP " +
                "could sign in as another's people. An app with one IdP lists its own domain.";
            yield break;
        }

        foreach (var domain in domains.Where(d => SamlEmailDomains.Normalize(d) is null))
            yield return
                $"{setting}:EmailDomains entry '{domain}' must be a domain, such as acme.com, with no '@' " +
                "and no wildcard.";
    }

    private static bool CanRead(string? certificate)
    {
        if (!SamlCertificates.TryRead(certificate, out var read))
            return false;
        read.Dispose();
        return true;
    }

    private static bool CanSign(ProviderEntry entry)
    {
        if (!SamlCertificates.TryReadSigningPair(entry.SpCertificate, entry.SpPrivateKey, out var pair))
            return false;
        pair.Dispose();
        return true;
    }

    /// <summary>An absolute https URL, or http to this machine, as an IdP in a container on a developer's
    /// machine or in CI is.</summary>
    private static bool IsFetchableUrl(string value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback));

    [GeneratedRegex("^[a-z0-9][a-z0-9-]*$")]
    private static partial Regex SlugPattern();
}
