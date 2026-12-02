using System.Text.RegularExpressions;
using AuthStackId.AuthStack.Saml;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>The checks of a SAML provider's setup, each naming the field to fix: at startup for an entry of
/// type <c>saml</c> in <see cref="AuthStackOptions.Providers"/>, which <see cref="AuthStackOptionsValidator"/>
/// runs, and when a provider is saved in the admin area (<see cref="SamlProviderChecks"/>), which runs the
/// same code.</summary>
/// <remarks>
/// A SAML setup is two systems typed in apart, and a mistake in it otherwise shows only at the first
/// sign-in, as a refused assertion. What can be known without the IdP is checked here. The IdP's
/// metadata is fetched at the first sign-in instead, so a network problem doesn't stop the app; a save in
/// the admin area fetches it too.
/// </remarks>
internal static partial class SamlSettingsValidator
{
    /// <summary>Why the <see cref="ReservedIds"/> can't be a SAML provider's, for a message.</summary>
    internal const string ReservedReason =
        "'discover' is a route beside the providers' own, and 'sso', 'magic-link' and 'passkey' are the ids of " +
        "other sign-in options.";

    /// <summary>The NameID formats an entry may ask for. A transient NameID changes at every sign-in,
    /// so it is not one of them.</summary>
    internal static readonly string[] NameIdFormats = ["emailAddress", "persistent"];

    /// <summary>The ids no SAML provider may have: <c>/saml/discover</c> is a route beside the providers'
    /// own, and <c>sso</c>, <c>magic-link</c> and <c>passkey</c> are the ids of other sign-in items in
    /// <c>/providers</c> and the sign-in component.</summary>
    internal static readonly string[] ReservedIds = ["discover", "sso", "magic-link", "passkey"];

    /// <summary>Refuses what in a SAML entry of the settings no sign-in could work with.</summary>
    /// <param name="id">The entry's key, which is also its id in the routes.</param>
    /// <param name="entry">The entry, of type <c>saml</c>.</param>
    /// <param name="app">The app-wide SAML settings, which give an entry what it doesn't set itself.</param>
    /// <returns>One message per refusal; empty when the entry is usable.</returns>
    internal static IEnumerable<string> Validate(string id, ProviderEntry entry, SamlOptions app)
    {
        var names = new SettingNames(id);

        // The id is a path segment of the routes and of the CSRF cookie's path, and the admin area keeps
        // its own providers under the same rule.
        if (!IsSlug(id))
            yield return
                $"AuthStack SAML provider '{id}' needs an id of lower-case letters, digits and hyphens, such " +
                "as 'acme': it is a path segment of the provider's sign-in, callback and metadata routes.";
        else if (IsReserved(id))
            yield return
                $"AuthStack SAML provider '{id}' can't have that id: {ReservedReason}";

        if (string.IsNullOrWhiteSpace(entry.SpEntityId) && string.IsNullOrWhiteSpace(app.SpEntityId))
            yield return
                $"{names.Of(nameof(ProviderEntry.SpEntityId))} must be set: the URI that names the app to the IdP, " +
                "such as https://app.example.com. It must be exactly what the IdP's admin entered (Okta: Audience " +
                "URI; Entra: Identifier). Or set AuthStack:Saml:SpEntityId, which every SAML provider takes.";

        if (entry.SignRequests && !CanSign(entry, app))
            yield return
                $"{names.Of(nameof(ProviderEntry.SignRequests))} is on, so {names.Of(nameof(ProviderEntry.SpCertificate))} " +
                $"and {names.Of(nameof(ProviderEntry.SpPrivateKey))} must be the app's signing certificate and its " +
                "private key, both PEM, belonging together, or AuthStack:Saml:SpCertificate and " +
                "AuthStack:Saml:SpPrivateKey, which every SAML provider takes. The docs give the openssl command " +
                "that makes them.";

        foreach (var error in Check(entry, names))
            yield return error.Message;
    }

    /// <summary>Refuses an app-wide signing certificate and key that can't sign: one without the other, or
    /// two that don't belong together.</summary>
    internal static IEnumerable<string> ValidateApp(SamlOptions app)
    {
        var certificate = !string.IsNullOrWhiteSpace(app.SpCertificate);
        var key = !string.IsNullOrWhiteSpace(app.SpPrivateKey);
        if ((certificate || key) && !CanSign(app.SpCertificate, app.SpPrivateKey))
            yield return
                "AuthStack:Saml:SpCertificate and AuthStack:Saml:SpPrivateKey must be set together: the app's " +
                "signing certificate and its private key, both PEM, belonging together. The docs give the " +
                "openssl command that makes them.";
    }

    /// <summary>The checks a SAML provider's setup gets wherever it comes from: the IdP, the email domains,
    /// the NameID format and the metadata's refresh interval. The app's entity ID and its signing key are
    /// checked by the caller, since a stored provider takes them from the app.</summary>
    /// <param name="entry">The provider's setup.</param>
    /// <param name="names">How a message names a field.</param>
    internal static IEnumerable<SamlFieldError> Check(ProviderEntry entry, SamlFieldNames names)
    {
        foreach (var error in CheckIdp(entry, names))
            yield return error;

        foreach (var error in CheckEmailDomains(entry.EmailDomains, names))
            yield return error;

        if (!NameIdFormats.Contains(entry.NameIdFormat, StringComparer.OrdinalIgnoreCase))
            yield return new SamlFieldError(
                nameof(ProviderEntry.NameIdFormat),
                $"{names.Of(nameof(ProviderEntry.NameIdFormat))} is '{entry.NameIdFormat}'. It must be " +
                "'emailAddress' or 'persistent': a transient NameID changes at every sign-in, so it can't name an " +
                "account.");

        if (entry.MetadataRefreshIntervalHours <= 0)
            yield return new SamlFieldError(
                nameof(ProviderEntry.MetadataRefreshIntervalHours),
                $"{names.Of(nameof(ProviderEntry.MetadataRefreshIntervalHours))} must be greater than zero: it is " +
                "how long the IdP's metadata is kept before it is fetched again.");
    }

    /// <summary>Whether an id is one a SAML provider may have as to its form: lower-case letters, digits and
    /// hyphens, starting with a letter or a digit.</summary>
    internal static bool IsSlug(string id) => SlugPattern().IsMatch(id);

    /// <summary>Whether an id is one of <see cref="ReservedIds"/>.</summary>
    internal static bool IsReserved(string id) => ReservedIds.Contains(id, StringComparer.OrdinalIgnoreCase);

    /// <summary>Whether two PEM strings make a certificate that can sign.</summary>
    internal static bool CanSign(string? certificatePem, string? privateKeyPem)
    {
        if (!SamlCertificates.TryReadSigningPair(certificatePem, privateKeyPem, out var pair))
            return false;
        pair.Dispose();
        return true;
    }

    /// <summary>Where the IdP's entity ID, sign-in URL and certificate come from: its metadata URL, or
    /// the three settings for an IdP without one, not both.</summary>
    private static IEnumerable<SamlFieldError> CheckIdp(ProviderEntry entry, SamlFieldNames names)
    {
        const string metadataUrl = nameof(ProviderEntry.MetadataUrl);
        const string idpEntityId = nameof(ProviderEntry.IdpEntityId);
        const string ssoUrl = nameof(ProviderEntry.SsoUrl);
        const string idpCertificate = nameof(ProviderEntry.IdpCertificate);
        var manual = new[] { entry.IdpEntityId, entry.SsoUrl, entry.IdpCertificate };

        if (!string.IsNullOrWhiteSpace(entry.MetadataUrl))
        {
            if (manual.Any(value => !string.IsNullOrWhiteSpace(value)))
                yield return new SamlFieldError(
                    metadataUrl,
                    $"{names.Entry} sets {names.Short(metadataUrl)} together with {names.Short(idpEntityId)}, " +
                    $"{names.Short(ssoUrl)} or {names.Short(idpCertificate)}. Set {names.Short(metadataUrl)}, from " +
                    "which all three are read, or the three for an IdP without a metadata URL, not both.");
            if (!IsFetchableUrl(entry.MetadataUrl))
                yield return new SamlFieldError(
                    metadataUrl,
                    $"{names.Of(metadataUrl)} '{entry.MetadataUrl}' must be an absolute https URL, or http on " +
                    "this machine: the IdP's signing certificate is read from it.");
            yield break;
        }

        if (manual.All(string.IsNullOrWhiteSpace))
        {
            yield return new SamlFieldError(
                metadataUrl,
                $"{names.Entry} needs the IdP's metadata: set {names.Short(metadataUrl)} to the IdP's metadata " +
                $"URL, or for an IdP without one, {names.Short(idpEntityId)}, {names.Short(ssoUrl)} and " +
                $"{names.Short(idpCertificate)}.");
            yield break;
        }

        if (string.IsNullOrWhiteSpace(entry.IdpEntityId))
            yield return new SamlFieldError(
                idpEntityId,
                $"{names.Of(idpEntityId)} must be set to the IdP's entity ID, its issuer, when " +
                $"{names.Short(metadataUrl)} isn't.");

        if (string.IsNullOrWhiteSpace(entry.SsoUrl))
            yield return new SamlFieldError(
                ssoUrl, $"{names.Of(ssoUrl)} must be set to the IdP's sign-in URL when {names.Short(metadataUrl)} isn't.");
        else if (!IsFetchableUrl(entry.SsoUrl))
            yield return new SamlFieldError(
                ssoUrl, $"{names.Of(ssoUrl)} '{entry.SsoUrl}' must be an absolute https URL, or http on this machine.");

        if (string.IsNullOrWhiteSpace(entry.IdpCertificate))
            yield return new SamlFieldError(
                idpCertificate,
                $"{names.Of(idpCertificate)} must be set to the IdP's signing certificate when " +
                $"{names.Short(metadataUrl)} isn't.");
        else if (!CanRead(entry.IdpCertificate))
            yield return new SamlFieldError(
                idpCertificate,
                $"{names.Of(idpCertificate)} can't be read as a certificate. Paste it as PEM, with its " +
                "-----BEGIN CERTIFICATE----- line, or as the base64 the IdP shows.");
    }

    private static IEnumerable<SamlFieldError> CheckEmailDomains(IReadOnlyCollection<string>? domains, SamlFieldNames names)
    {
        const string field = nameof(ProviderEntry.EmailDomains);
        if (domains is null || domains.Count == 0 || domains.All(string.IsNullOrWhiteSpace))
        {
            yield return new SamlFieldError(
                field,
                $"{names.Of(field)} must list the address domains this IdP may sign in, such as acme.com. An " +
                "account is found by its address, so without them one company's IdP could sign in as another's " +
                "people. An app with one IdP lists its own domain.");
            yield break;
        }

        foreach (var domain in domains.Where(d => SamlEmailDomains.Normalize(d) is null))
            yield return new SamlFieldError(
                field,
                $"{names.Of(field)} entry '{domain}' must be a domain, such as acme.com, with no '@' and no wildcard.");
    }

    private static bool CanRead(string? certificate)
    {
        if (!SamlCertificates.TryRead(certificate, out var read))
            return false;
        read.Dispose();
        return true;
    }

    /// <summary>Whether a settings entry signs with a pair that works: its own when it sets either half,
    /// else the app's.</summary>
    private static bool CanSign(ProviderEntry entry, SamlOptions app) =>
        string.IsNullOrWhiteSpace(entry.SpCertificate) && string.IsNullOrWhiteSpace(entry.SpPrivateKey)
            ? CanSign(app.SpCertificate, app.SpPrivateKey)
            : CanSign(entry.SpCertificate, entry.SpPrivateKey);

    /// <summary>An absolute https URL, or http to this machine, as an IdP in a container on a developer's
    /// machine or in CI is.</summary>
    private static bool IsFetchableUrl(string value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback));

    [GeneratedRegex("^[a-z0-9][a-z0-9-]*$")]
    private static partial Regex SlugPattern();

    /// <summary>How the startup messages name a field: by its setting, under the entry's key.</summary>
    private sealed class SettingNames(string id) : SamlFieldNames
    {
        public override string Entry => $"AuthStack:Providers:{id}";

        public override string Of(string field) => $"{Entry}:{field}";

        public override string Short(string field) => field;
    }
}

/// <summary>How a check's message names a field of a SAML provider's setup: the setting at startup, the
/// form's label in the admin area.</summary>
internal abstract class SamlFieldNames
{
    /// <summary>The provider as a whole, the subject of a message about more than one field.</summary>
    public abstract string Entry { get; }

    /// <summary>A field as the subject of a message.</summary>
    /// <param name="field">The field's name on <see cref="ProviderEntry"/>.</param>
    public abstract string Of(string field);

    /// <summary>A field named inside a message about another.</summary>
    /// <param name="field">The field's name on <see cref="ProviderEntry"/>.</param>
    public abstract string Short(string field);
}

/// <summary>One refusal of a SAML provider's setup.</summary>
/// <param name="Field">The field to fix, by its name on <see cref="ProviderEntry"/>; null for a refusal of
/// the setup as a whole.</param>
/// <param name="Message">What is wrong and how to fix it, naming the field.</param>
internal sealed record SamlFieldError(string? Field, string Message);
