using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Saml;

/// <summary>The checks a SAML provider passes before the admin area saves it: the startup checks of a SAML
/// entry, the same code (<see cref="SamlSettingsValidator"/>), and what only a save can check: the IdP's
/// metadata fetched now, an id and domains no other provider has, and the app's own SAML settings.</summary>
/// <remarks>
/// A provider of the settings is checked when the app starts, and its metadata at the first sign-in. One
/// added in the admin area takes effect at once, so it is checked in full when it is saved, and a wrong
/// metadata URL is refused then rather than at someone's sign-in.
/// </remarks>
internal sealed class SamlProviderChecks(SamlProviders providers, IOptions<AuthStackOptions> options)
{
    /// <summary>The longest id: the EF Core column's size.</summary>
    internal const int MaxIdLength = 64;

    /// <summary>The longest display name.</summary>
    internal const int MaxNameLength = 128;

    private static readonly SamlFieldNames Labels = new FormLabels();

    /// <summary>Checks a provider about to be saved.</summary>
    /// <param name="candidate">The provider as it would be stored.</param>
    /// <param name="isNew">Whether it is being added, so its id is checked; an id never changes.</param>
    /// <returns>Each refusal with the field it names; empty when it may be saved.</returns>
    public async Task<IReadOnlyList<SamlFieldError>> CheckAsync(
        StoredSamlProvider candidate, bool isNew, CancellationToken cancellationToken = default)
    {
        var opts = options.Value;
        var errors = new List<SamlFieldError>();

        if (string.IsNullOrWhiteSpace(opts.Saml.SpEntityId))
            errors.Add(new SamlFieldError(
                null,
                "AuthStack:Saml:SpEntityId isn't set in the app's settings. Every provider added here takes the " +
                "app's entity ID from it: set it to the URI that names the app to the IdPs, such as " +
                "https://app.example.com, and restart the app."));
        if (AuthStackSite.All(opts).Any(site => string.IsNullOrWhiteSpace(site.BackendUrl)))
            errors.Add(new SamlFieldError(
                null,
                "AuthStackOptions.BackendUrl isn't set in the app's settings. The callback URL each IdP posts to is " +
                "built from it: set it to the backend's address, and restart the app."));

        if (isNew)
            errors.AddRange(CheckId(candidate.Id, opts));
        errors.AddRange(CheckName(candidate.Name));

        var entry = SamlProviders.EntryOf(candidate);
        errors.AddRange(SamlSettingsValidator.Check(entry, Labels));

        if (candidate.HttpTimeoutSeconds is < 1 or > ProviderEntry.MaxHttpTimeoutSeconds)
            errors.Add(new SamlFieldError(
                nameof(ProviderEntry.HttpTimeoutSeconds),
                $"{Labels.Of(nameof(ProviderEntry.HttpTimeoutSeconds))} is {candidate.HttpTimeoutSeconds} seconds. " +
                $"It must be from 1 to {ProviderEntry.MaxHttpTimeoutSeconds}."));

        if (candidate.SignRequests && !SamlSettingsValidator.CanSign(opts.Saml.SpCertificate, opts.Saml.SpPrivateKey))
            errors.Add(new SamlFieldError(
                nameof(ProviderEntry.SignRequests),
                $"{Labels.Of(nameof(ProviderEntry.SignRequests))} is on, but the app has no signing certificate " +
                "and key: set AuthStack:Saml:SpCertificate and AuthStack:Saml:SpPrivateKey in its settings, and " +
                "restart the app. The docs give the openssl command that makes them."));

        errors.AddRange(await CheckDomainsAsync(candidate, cancellationToken));

        // Fetched only for a URL the checks above took, and once nothing else stops the save: a fetch waits
        // up to the provider's timeout.
        if (errors.Count == 0 && !string.IsNullOrWhiteSpace(candidate.MetadataUrl))
            errors.AddRange(await FetchMetadataAsync(candidate, cancellationToken));

        return errors;
    }

    private static IEnumerable<SamlFieldError> CheckId(string id, AuthStackOptions opts)
    {
        const string field = nameof(StoredSamlProvider.Id);
        if (string.IsNullOrEmpty(id) || id.Length > MaxIdLength || !SamlSettingsValidator.IsSlug(id))
            yield return new SamlFieldError(
                field,
                $"Id '{id}' must be 1 to {MaxIdLength} lower-case letters, digits and hyphens, starting with a " +
                "letter or digit, such as 'acme': it is a path segment of the provider's sign-in, callback and " +
                "metadata routes.");
        else if (SamlSettingsValidator.IsReserved(id))
            yield return new SamlFieldError(field, $"Id '{id}' can't be a SAML provider's: {SamlSettingsValidator.ReservedReason}");
        else if (opts.Providers.ContainsKey(id))
            yield return new SamlFieldError(
                field,
                $"Id '{id}' is the id of a provider in the app's settings (AuthStack:Providers:{id}). An id belongs " +
                "to one provider: choose another.");
    }

    private static IEnumerable<SamlFieldError> CheckName(string name)
    {
        const string field = nameof(StoredSamlProvider.Name);
        if (string.IsNullOrWhiteSpace(name))
            yield return new SamlFieldError(field, "Name must be set: the name this list shows, such as the customer's.");
        else if (name.Length > MaxNameLength || name.Any(char.IsControl))
            yield return new SamlFieldError(
                field, $"Name must be at most {MaxNameLength} characters, with no line breaks or control characters.");
    }

    /// <summary>Refuses a domain another provider lists, stored or in the settings, on or off: sign-in by
    /// address picks the provider by the domain, so a domain belongs to one IdP.</summary>
    private async Task<IEnumerable<SamlFieldError>> CheckDomainsAsync(StoredSamlProvider candidate, CancellationToken ct)
    {
        var domains = SamlEmailDomains.Of(candidate.EmailDomains);
        if (domains.Count == 0)
            return [];

        var others = (await providers.ListAllAsync(ct))
            .Where(provider => !provider.Id.Equals(candidate.Id, StringComparison.OrdinalIgnoreCase));
        var errors = new List<SamlFieldError>();
        foreach (var other in others)
        {
            foreach (var domain in other.EmailDomains.Where(domains.Contains).Order(StringComparer.Ordinal))
            {
                var source = other.Stored is null ? "in the app's settings" : "added here";
                errors.Add(new SamlFieldError(
                    nameof(StoredSamlProvider.EmailDomains),
                    $"{Labels.Of(nameof(ProviderEntry.EmailDomains))} lists '{domain}', which SAML provider " +
                    $"'{other.Id}', {source}, has. A domain belongs to one provider: sign-in by address picks the " +
                    "provider by the address's domain."));
            }
        }
        return errors;
    }

    /// <summary>Fetches and reads the IdP's metadata, so a wrong metadata URL is refused now.</summary>
    /// <remarks>The fetch logs nothing: a URL it can't read is the admin's typo, which the refusal shows
    /// them, not the Error a failed fetch logs at sign-in.</remarks>
    private async Task<IEnumerable<SamlFieldError>> FetchMetadataAsync(StoredSamlProvider candidate, CancellationToken ct)
    {
        try
        {
            await providers.Candidate(candidate, NullLogger.Instance).GetIdpAsync(ct);
            return [];
        }
        catch (SamlMetadataException ex)
        {
            // The fetch's own words, as one sentence of the message: "Connection refused (host:port)" has no stop.
            var why = (ex.InnerException?.Message ?? ex.Message).TrimEnd();
            if (!why.EndsWith('.'))
                why += ".";
            return
            [
                new SamlFieldError(
                    nameof(StoredSamlProvider.MetadataUrl),
                    $"{Labels.Of(nameof(ProviderEntry.MetadataUrl))} '{candidate.MetadataUrl}' couldn't be read as " +
                    $"the IdP's metadata: {why} Check the URL the IdP gives for its SAML metadata, and that this " +
                    "app's server can reach it."),
            ];
        }
    }

    /// <summary>How a save's message names a field: by its label on the admin area's form.</summary>
    private sealed class FormLabels : SamlFieldNames
    {
        private static readonly Dictionary<string, string> Names = new(StringComparer.Ordinal)
        {
            [nameof(ProviderEntry.MetadataUrl)] = "Metadata URL",
            [nameof(ProviderEntry.IdpEntityId)] = "IdP entity ID",
            [nameof(ProviderEntry.SsoUrl)] = "IdP sign-in URL",
            [nameof(ProviderEntry.IdpCertificate)] = "IdP certificate",
            [nameof(ProviderEntry.EmailDomains)] = "Email domains",
            [nameof(ProviderEntry.NameIdFormat)] = "NameID format",
            [nameof(ProviderEntry.SignRequests)] = "Sign requests",
            [nameof(ProviderEntry.MetadataRefreshIntervalHours)] = "Metadata refresh interval",
            [nameof(ProviderEntry.HttpTimeoutSeconds)] = "HTTP timeout",
        };

        public override string Entry => "The provider";

        public override string Of(string field) => Names.GetValueOrDefault(field, field);

        public override string Short(string field) => Of(field);
    }
}
