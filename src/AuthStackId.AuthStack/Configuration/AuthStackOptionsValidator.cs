using System.Diagnostics.CodeAnalysis;
using AuthStackId.AuthStack.Models;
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

        if (options.RotationGraceSeconds < 0)
            errors.Add("AuthStackOptions.RotationGraceSeconds must not be negative.");

        if (options.RotationGraceSeconds > AuthStackOptions.MaxRotationGraceSeconds)
            errors.Add(
                $"AuthStackOptions.RotationGraceSeconds must be at most {AuthStackOptions.MaxRotationGraceSeconds}. " +
                "Crossed refreshes arrive within seconds of each other, and the store keeps the marker a rotation " +
                "leaves for a limited time, after which a replay is no longer forwarded.");

        // Absolute cap shorter than the idle window makes the idle setting unreachable —
        // the absolute always fires first. Refused at startup, so the misconfiguration is caught there.
        if (options.SessionAbsoluteMinutes.HasValue &&
            options.SessionAbsoluteMinutes.Value < options.SessionIdleMinutes)
            errors.Add(
                "AuthStackOptions.SessionAbsoluteMinutes is shorter than SessionIdleMinutes. " +
                "The absolute cap will always fire first, making the idle setting have no effect.");

        // The browser is sent back to the frontend after sign-in, and that address comes from
        // configuration only: taken from the Host header, it would be an open redirect.
        // BackendUrlValidator adds the flows that need BackendUrl itself.
        var oneSite = !string.IsNullOrWhiteSpace(options.FrontendUrl) || !string.IsNullOrWhiteSpace(options.BackendUrl);
        if (options.Sites.Count > 0)
        {
            if (oneSite)
                errors.Add(
                    "AuthStackOptions.Sites is set together with FrontendUrl or BackendUrl. Set Sites for an app " +
                    "that signs in on several sites, or FrontendUrl and BackendUrl for an app on one, not both.");
            errors.AddRange(ValidateSites(options.Sites));
        }
        else if (!oneSite)
            errors.Add(
                "Either AuthStackOptions.FrontendUrl or AuthStackOptions.BackendUrl must be configured, or Sites " +
                "for an app on several sites. The browser is redirected there after sign-in, and AuthStack " +
                "never takes that address from the request's Host header, which whoever sends the request controls.");

        errors.AddRange(ValidateBaseUrl(
            nameof(AuthStackOptions.BackendUrl), options.BackendUrl,
            "https://api.example.com", "the redirect URI sent to an OAuth provider"));
        errors.AddRange(ValidateBackendUrlPath(options.BackendUrl));
        errors.AddRange(ValidateBaseUrl(
            nameof(AuthStackOptions.FrontendUrl), options.FrontendUrl,
            "https://app.example.com", "the address a sign-in and a magic-link email end on"));

        // The path is joined to the frontend's base as it is, so anything but a plain path would
        // put the nonce somewhere the frontend's route doesn't read it.
        if (!options.FrontendCallbackPath.StartsWith('/')
            || options.FrontendCallbackPath.StartsWith("//", StringComparison.Ordinal)
            || options.FrontendCallbackPath.IndexOfAny(['?', '#']) >= 0)
            errors.Add(
                $"AuthStackOptions.FrontendCallbackPath '{options.FrontendCallbackPath}' must be a path that " +
                "starts with a single '/', with no query or fragment, such as '/auth/callback'.");

        foreach (var (id, entry) in options.Providers)
        {
            errors.AddRange(ValidateEmailTrust(id, entry));
            errors.AddRange(ValidateHttpTimeout(id, entry));
            if (entry.IsSaml)
                errors.AddRange(SamlSettingsValidator.Validate(id, entry, options.Saml));
        }
        errors.AddRange(SamlSettingsValidator.ValidateApp(options.Saml));
        errors.AddRange(ValidateSamlDomains(options.Providers));

        if (options.Flows.HasFlag(AuthFlows.Extension))
            errors.AddRange(ValidateExtensionRedirectUris(options.ExtensionRedirectUris));

        return errors.Count > 0
            ? ValidateOptionsResult.Fail(errors)
            : ValidateOptionsResult.Success;
    }

    /// <summary>Refuses a base URL that isn't an absolute http or https URL, or that has a query or
    /// fragment. A blank one is unset, which the checks for a missing URL handle.</summary>
    /// <remarks>
    /// AuthStack adds a path to these URLs to build the links it sends out, so a value without a scheme
    /// gives links that don't work, and a query or fragment would swallow the path. A trailing slash
    /// never gets here: <c>AddAuthStack</c> trims it before validation. A path of the URL's own is
    /// checked apart, for <see cref="AuthStackOptions.BackendUrl"/> alone
    /// (<see cref="ValidateBackendUrlPath"/>).
    /// </remarks>
    /// <param name="setting">The setting's name, for the message.</param>
    /// <param name="value">The configured URL.</param>
    /// <param name="example">A valid value, for the message.</param>
    /// <param name="use">What AuthStack builds from the URL, for the message.</param>
    /// <returns>One message per refusal; empty when the URL is usable.</returns>
    private static IEnumerable<string> ValidateBaseUrl(string setting, string value, string example, string use)
    {
        if (string.IsNullOrWhiteSpace(value))
            yield break;

        if (!TryParseHttpUrl(value, out _))
        {
            yield return
                $"AuthStackOptions.{setting} '{value}' must be an absolute http or https URL, such as " +
                $"{example}. AuthStack adds a path to it to build {use}, and a value that is not a " +
                "URL gives an address that doesn't work.";
            yield break;
        }

        if (value.IndexOfAny(['?', '#']) >= 0)
            yield return
                $"AuthStackOptions.{setting} '{value}' must not have a query or fragment. AuthStack adds " +
                $"a path to it to build {use}, and a query or fragment would swallow that path.";
    }

    /// <summary>Refuses a <see cref="AuthStackOptions.BackendUrl"/> with a path, such as
    /// <c>https://example.com/api</c>.</summary>
    /// <remarks>
    /// The provider callback is built from the whole URL, but the cookies name the routes' path from
    /// the prefix alone (<c>RoutePath</c>). Routes reached under the URL's path would get none of them:
    /// every sign-in through a provider would fail with <c>csrf_missing</c>, and the session would
    /// never refresh. A path of the app's own goes in the prefix instead. A value that isn't an http
    /// or https URL is <see cref="ValidateBaseUrl"/>'s to refuse, and a blank one is unset.
    /// </remarks>
    /// <param name="value">The configured <see cref="AuthStackOptions.BackendUrl"/>, or a site's.</param>
    /// <param name="setting">The setting's name, for the message.</param>
    /// <returns>The refusal; empty when the URL has no path.</returns>
    private static IEnumerable<string> ValidateBackendUrlPath(string value, string setting = nameof(AuthStackOptions.BackendUrl))
    {
        if (!TryParseHttpUrl(value, out var parsed) || parsed.AbsolutePath == "/")
            yield break;

        var path = parsed.AbsolutePath.Trim('/');
        // A path that already ends in the default prefix is most likely the routes' own path, put in
        // BackendUrl by mistake, so it is the prefix as it is.
        var prefix = path == "authstack" || path.EndsWith("/authstack", StringComparison.Ordinal)
            ? path
            : $"{path}/authstack";
        yield return
            $"AuthStackOptions.{setting} '{value}' must have no path: set it to the backend's origin, " +
            $"{parsed.GetLeftPart(UriPartial.Authority)}, and put the path in the prefix instead, such as " +
            $"MapOAuthRoutes(\"{prefix}\"). AuthStack's cookies name the routes' path from the " +
            $"prefix alone, so routes reached under '/{path}' would get none of them, and every sign-in " +
            "through a provider would fail.";
    }

    /// <summary>Refuses a site with no backend address, with one that isn't a usable base URL, and two
    /// sites at one backend origin.</summary>
    /// <remarks>
    /// A request is matched to its site by the origin of the site's backend address, the one the
    /// browser uses for AuthStack's routes there, so every site needs one, and no two can share it:
    /// a request at that origin couldn't tell them apart.
    /// </remarks>
    /// <param name="sites">The configured <see cref="AuthStackOptions.Sites"/>.</param>
    /// <returns>One message per refusal; empty when the list is usable.</returns>
    private static IEnumerable<string> ValidateSites(IReadOnlyList<SiteEntry> sites)
    {
        var origins = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < sites.Count; i++)
        {
            var site = sites[i];
            var backend = $"Sites[{i}].BackendUrl";
            if (string.IsNullOrWhiteSpace(site.BackendUrl))
                yield return
                    $"AuthStackOptions.{backend} must be configured. A request is matched to its site by this " +
                    "address, the one the browser uses for AuthStack's routes on the site, and the redirect URI " +
                    "sent to an OAuth provider is built from it.";

            foreach (var error in ValidateBaseUrl(backend, site.BackendUrl, "https://vault.example.com", "the redirect URI sent to an OAuth provider"))
                yield return error;
            foreach (var error in ValidateBackendUrlPath(site.BackendUrl, backend))
                yield return error;
            foreach (var error in ValidateBaseUrl(
                $"Sites[{i}].FrontendUrl", site.FrontendUrl, "https://vault.example.com",
                "the address a sign-in and a magic-link email on the site end on"))
                yield return error;

            if (!TryParseHttpUrl(site.BackendUrl, out _) || AuthStackSite.OriginOf(site.BackendUrl) is not { } origin)
                continue;
            if (origins.TryGetValue(origin, out var first))
                yield return
                    $"AuthStackOptions.{backend} is at {origin}, as Sites[{first}].BackendUrl is. A request is " +
                    "matched to its site by that origin, so two sites can't share one.";
            else
                origins[origin] = i;
        }
    }

    /// <summary>Parses an absolute http or https URL. On Unix, <see cref="Uri.TryCreate(string, UriKind, out Uri)"/>
    /// also takes <c>/api</c> as a file URI and <c>localhost:5173</c> as one whose scheme is
    /// <c>localhost</c>, so the scheme is checked too.</summary>
    /// <param name="value">The configured URL.</param>
    /// <param name="parsed">The URL, when it is one.</param>
    /// <returns>Whether <paramref name="value"/> is an absolute http or https URL.</returns>
    private static bool TryParseHttpUrl(string value, [NotNullWhen(true)] out Uri? parsed) =>
        Uri.TryCreate(value, UriKind.Absolute, out parsed)
        && (parsed.Scheme == Uri.UriSchemeHttp || parsed.Scheme == Uri.UriSchemeHttps);

    /// <summary>Refuses the extension flow without a redirect URI to send its result to, or with one
    /// that isn't an absolute https URI without a fragment.</summary>
    /// <remarks>
    /// The redirect URI is what keeps the result from whoever started the sign-in: without one, the
    /// flow has nowhere safe to deliver it. Browsers give extensions https redirect URIs
    /// (<c>chromiumapp.org</c>, <c>allizom.org</c>), and a fragment would swallow the query the
    /// result is added to.
    /// </remarks>
    /// <param name="uris">The configured <see cref="AuthStackOptions.ExtensionRedirectUris"/>.</param>
    /// <returns>One message per refusal; empty when the list is usable.</returns>
    private static IEnumerable<string> ValidateExtensionRedirectUris(IReadOnlyCollection<string> uris)
    {
        if (uris.Count == 0)
        {
            yield return
                "AuthStackOptions.ExtensionRedirectUris must list the redirect URI of each browser " +
                "extension allowed to sign in when Flows includes Extension. The sign-in result is sent " +
                "only to a listed URI, so a sign-in someone else started never reaches them.";
            yield break;
        }

        foreach (var uri in uris)
        {
            if (!Uri.TryCreate(uri, UriKind.Absolute, out var parsed)
                || parsed.Scheme != Uri.UriSchemeHttps
                || parsed.Fragment.Length > 0)
                yield return
                    $"AuthStackOptions.ExtensionRedirectUris entry '{uri}' must be an absolute https URI " +
                    "without a fragment, such as https://<extension-id>.chromiumapp.org/.";
        }
    }

    /// <summary>Refuses a provider whose email-trust policy is unstated where it must be stated,
    /// unsatisfiable, or incoherent with its tenant.</summary>
    /// <remarks>
    /// A misconfigured identity provider is not a degraded feature, it is an open door, so these
    /// are boot failures rather than per-request surprises. Each rule stops at the first problem it
    /// finds, because the later checks only make sense once the earlier ones hold.
    /// </remarks>
    /// <param name="id">The provider's configuration key.</param>
    /// <param name="entry">The provider's configuration entry.</param>
    /// <returns>One message per refusal; empty when the entry is coherent.</returns>
    private static IEnumerable<string> ValidateEmailTrust(string id, ProviderEntry entry)
    {
        // magic-link shares the Providers dictionary but is not an OAuth provider. Clicking a
        // single-use token delivered to the address is the proof, so no EmailVerification applies.
        if (id.Equals("magic-link", StringComparison.OrdinalIgnoreCase))
            yield break;

        // Mirrors ServiceCollectionExtensions: AuthStack builds nothing from an entry without
        // credentials, or from an unknown id that is not generic OIDC, so there is no provider to
        // check its settings against. Sign-in holds an app's own provider to a set stated there.
        if (!IsRegisteredProvider(id, entry))
            yield break;

        // A SAML entry's id is the integrator's own, "microsoft" included.
        var isMicrosoft = !entry.IsSaml && id.Equals("microsoft", StringComparison.OrdinalIgnoreCase);

        if (isMicrosoft && entry.EmailTrust is null)
        {
            yield return
                "AuthStack provider 'microsoft' must set EmailTrust — Microsoft has no safe default. " +
                "Use [\"DomainOwnerVerified\", \"TenantRestricted\"] with Tenant \"common\" to serve both " +
                "personal and organizational accounts, or [\"TenantRestricted\"] with Tenant " +
                "\"consumers\" to serve personal accounts only.";
            yield break;
        }

        var permitted = EmailTrustPolicy.Resolve(id, entry);
        if (permitted.Count == 0)
        {
            yield return
                $"AuthStack provider '{id}' has an empty EmailTrust set, so no sign-in could ever " +
                "satisfy it. Remove the setting to take the provider's default, or name a basis.";
            yield break;
        }

        var producible = EmailTrustPolicy.Producible(id, entry);
        foreach (var basis in permitted.Where(b => !producible.Contains(b)))
            yield return
                $"AuthStack provider '{id}' lists EmailTrust value '{basis}', which it cannot produce. " +
                $"Permitted values for this provider: {string.Join(", ", producible)}.";

        if (!isMicrosoft)
            yield break;

        // An omitted Tenant is not "unset": GetMetadataAddress() resolves null to "common", so the
        // config file reads as saying nothing while the provider admits every Entra tenant.
        if (string.IsNullOrWhiteSpace(entry.Tenant))
        {
            yield return
                "AuthStack provider 'microsoft' must set Tenant explicitly. An omitted Tenant " +
                "resolves to \"common\", which admits every Entra tenant — not what an absent value " +
                "looks like.";
            yield break;
        }

        // "organizations" excludes the consumer tenant and names no single tenant, so neither branch
        // that yields TenantRestricted can ever fire under it.
        if (permitted.Contains(EmailVerification.TenantRestricted)
            && entry.Tenant.Equals("organizations", StringComparison.OrdinalIgnoreCase))
            yield return
                "AuthStack provider 'microsoft' lists EmailTrust value 'TenantRestricted' with " +
                "Tenant \"organizations\", which restricts nothing this code can verify: it excludes " +
                "the consumer tenant and names no single tenant. Use \"common\", \"consumers\", or a " +
                "tenant id.";
    }

    /// <summary>Refuses a provider timeout that HttpClient doesn't take.</summary>
    /// <remarks>
    /// HttpClient throws for it only when the provider's client is first made, at a sign-in or the
    /// first request that lists the providers, so without this rule the value would fail there.
    /// </remarks>
    /// <param name="id">The provider's configuration key.</param>
    /// <param name="entry">The provider's configuration entry.</param>
    /// <returns>One message when the timeout is out of range; empty otherwise.</returns>
    private static IEnumerable<string> ValidateHttpTimeout(string id, ProviderEntry entry)
    {
        // An entry that is never registered never makes a request.
        if (!IsRegisteredProvider(id, entry))
            yield break;

        if (entry.HttpTimeoutSeconds is < 1 or > ProviderEntry.MaxHttpTimeoutSeconds)
            yield return
                $"AuthStack provider '{id}' sets HttpTimeoutSeconds to {entry.HttpTimeoutSeconds}. It is " +
                $"the timeout of each request to the provider, and must be from 1 to " +
                $"{ProviderEntry.MaxHttpTimeoutSeconds}, the longest HttpClient takes.";
    }

    /// <summary>Refuses two SAML entries that list one email domain. Sign-in by address picks the provider
    /// by the address's domain, so a domain belongs to one IdP.</summary>
    private static IEnumerable<string> ValidateSamlDomains(IReadOnlyDictionary<string, ProviderEntry> providers)
    {
        var owners = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (id, entry) in providers.Where(p => p.Value.IsSaml))
        {
            foreach (var domain in Saml.SamlEmailDomains.Of(entry.EmailDomains))
            {
                if (owners.TryAdd(domain, id))
                    continue;
                yield return
                    $"AuthStack:Providers:{owners[domain]}:EmailDomains and AuthStack:Providers:{id}:EmailDomains " +
                    $"both list '{domain}'. A domain belongs to one SAML provider: sign-in by address picks the " +
                    "provider by the address's domain, and either IdP could sign in that domain's people.";
            }
        }
    }

    /// <summary>Whether this entry becomes a provider, mirroring ServiceCollectionExtensions: a SAML
    /// entry always does, and an OAuth one only with its credentials, as a built-in id or as generic
    /// OIDC.</summary>
    internal static bool IsRegisteredProvider(string id, ProviderEntry entry) =>
        entry.IsSaml
        || (entry.IsConfigured
            && (id.ToLowerInvariant() is "google" or "github" or "microsoft"
                || entry.Type.Equals("oidc", StringComparison.OrdinalIgnoreCase)));
}
