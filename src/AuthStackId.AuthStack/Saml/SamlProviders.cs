using System.Collections.Concurrent;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Saml;

/// <summary>The one place every SAML route, <c>/providers</c> and <c>/oauth/login</c>'s forwarding find
/// a SAML provider. Two sources: the entries of type <c>saml</c> in <see cref="AuthStackOptions.Providers"/>,
/// and with the admin area, the providers added there (<see cref="IAuthStackSamlProviderStore"/>).</summary>
/// <remarks>
/// <para>
/// The settings are asked first, then the store. An id is unique across both: the admin area refuses an id
/// the settings use, and startup refuses a settings entry under a stored id (<see cref="SamlProviderStartupCheck"/>).
/// So is a domain, which sign-in by address relies on.
/// </para>
/// <para>
/// A stored provider is read by id at each lookup, one key read, so a change made on one app instance takes
/// effect at the next sign-in on every other. The provider built from it, with the IdP's metadata it
/// fetched, is kept by id and the record's version and creation time, so it is rebuilt only after an edit,
/// or when the provider was deleted and added again under the same id. Nothing else may look a SAML
/// provider up on its own. Ids are compared without regard to case, as configuration keys are; stored ids
/// are lower case.
/// </para>
/// </remarks>
internal sealed class SamlProviders
{
    /// <summary>How close to its expiry a configured IdP certificate is warned about at startup.</summary>
    internal static readonly TimeSpan CertificateWarning = TimeSpan.FromDays(30);

    private readonly Dictionary<string, SamlProvider> _fromSettings;
    private readonly IAuthStackSamlProviderStore? _store;
    private readonly ConcurrentDictionary<string, SamlProvider> _built = new(StringComparer.Ordinal);
    private readonly SamlOptions _app;
    private readonly IHttpClientFactory _http;
    private readonly TimeProvider _time;
    private readonly ILogger<SamlProviders> _logger;

    public SamlProviders(
        IOptions<AuthStackOptions> options, IServiceProvider services, IHttpClientFactory http, TimeProvider time,
        ILogger<SamlProviders> logger)
    {
        _app = options.Value.Saml;
        _http = http;
        _time = time;
        _logger = logger;
        _fromSettings = options.Value.Providers
            .Where(entry => entry.Value.IsSaml)
            .ToDictionary(
                entry => entry.Key,
                entry => new SamlProvider(entry.Key, entry.Value, _app, http, time, logger),
                StringComparer.OrdinalIgnoreCase);
        // Only the admin area adds providers, and reads the store.
        _store = services.GetService<AdminOptions>() is { AccessCheck: not null }
            ? services.GetService<IAuthStackSamlProviderStore>()
            : null;

        foreach (var provider in _fromSettings.Values)
            WarnOfExpiry(provider, time.GetUtcNow(), logger);
    }

    /// <summary>The store of the providers added in the admin area; null without the admin area, or when no
    /// store call registered one.</summary>
    public IAuthStackSamlProviderStore? Store => _store;

    /// <summary>The SAML provider with this id people may sign in with, or null when there is none or it
    /// is off.</summary>
    public async Task<SamlProvider?> FindAsync(string id, CancellationToken cancellationToken = default) =>
        await FindAnyAsync(id, cancellationToken) is { } provider && provider.Stored is not { Enabled: false }
            ? provider
            : null;

    /// <summary>The SAML provider with this id, on or off, or null when there is none: for the admin area,
    /// and for the SP metadata, which an IdP's admin imports before the provider is turned on.</summary>
    public async Task<SamlProvider?> FindAnyAsync(string id, CancellationToken cancellationToken = default)
    {
        if (_fromSettings.TryGetValue(id, out var fromSettings))
            return fromSettings;
        if (_store is null)
            return null;

        // The id comes from the request's path, so it is anything anyone typed. A stored provider's is a
        // slug the admin area checked, so anything else is no stored provider, and never reaches the store,
        // where such a key could name something else (Redis's "{id}:version") or be over a key's size.
        var key = id.ToLowerInvariant();
        if (key.Length > SamlProviderChecks.MaxIdLength || !SamlSettingsValidator.IsSlug(key))
            return null;
        if (await _store.GetAsync(key, cancellationToken) is { } stored)
            return Build(stored);
        _built.TryRemove(key, out _);
        return null;
    }

    /// <summary>Every SAML provider people may sign in with: the settings' in their order, then the stored
    /// ones that are on, by id.</summary>
    public async Task<IReadOnlyList<SamlProvider>> ListAsync(CancellationToken cancellationToken = default) =>
        (await ListAllAsync(cancellationToken)).Where(provider => provider.Stored is not { Enabled: false }).ToList();

    /// <summary>Every SAML provider, off ones included: the settings' in their order, then the stored ones
    /// by id. A stored provider under an id the settings use is left out, as a lookup never finds it.</summary>
    public async Task<IReadOnlyList<SamlProvider>> ListAllAsync(CancellationToken cancellationToken = default)
    {
        var providers = _fromSettings.Values.ToList();
        if (_store is null)
            return providers;

        var stored = await _store.ListAsync(cancellationToken);
        providers.AddRange(stored
            .Where(record => !_fromSettings.ContainsKey(record.Id))
            .OrderBy(record => record.Id, StringComparer.Ordinal)
            .Select(Build));
        return providers;
    }

    /// <summary>The provider people with an address in this domain sign in with, for sign-in by address:
    /// one that is on and lists the domain, the settings' first. Null when none does.</summary>
    /// <param name="domain">The address's domain, normalized (<see cref="SamlEmailDomains.DomainOf"/>).</param>
    public async Task<SamlProvider?> FindByDomainAsync(string domain, CancellationToken cancellationToken = default) =>
        (await ListAsync(cancellationToken)).FirstOrDefault(provider => provider.EmailDomains.Contains(domain));

    /// <summary>A provider built from a stored record, which isn't kept: for the checks a save makes before
    /// the record is stored, such as fetching the IdP's metadata.</summary>
    /// <param name="record">The record, stored or about to be.</param>
    /// <param name="logger">Where it logs; the registry's own when null.</param>
    public SamlProvider Candidate(StoredSamlProvider record, ILogger? logger = null) =>
        new(record.Id, EntryOf(record), _app, _http, _time, logger ?? _logger, record);

    /// <summary>The setup of a stored provider as a SAML entry of the settings, without the three fields
    /// that belong to the app: <see cref="SamlProvider"/> takes those from <c>AuthStack:Saml</c>.</summary>
    internal static ProviderEntry EntryOf(StoredSamlProvider record) => new()
    {
        Type = ProviderEntry.SamlType,
        MetadataUrl = record.MetadataUrl,
        IdpEntityId = record.IdpEntityId,
        SsoUrl = record.SsoUrl,
        IdpCertificate = record.IdpCertificate,
        EmailDomains = [.. record.EmailDomains],
        NameIdFormat = record.NameIdFormat,
        SignRequests = record.SignRequests,
        ForceAuthn = record.ForceAuthn,
        MetadataRefreshIntervalHours = record.MetadataRefreshIntervalHours,
        HttpTimeoutSeconds = record.HttpTimeoutSeconds,
    };

    /// <summary>The provider of a stored record, built once per version of the record.</summary>
    private SamlProvider Build(StoredSamlProvider record)
    {
        if (_built.TryGetValue(record.Id, out var built) && IsBuiltFrom(built, record))
            return built;

        var provider = Candidate(record);
        // Two lookups at once may both build it; either is right, and the one kept wins from then on.
        return _built.AddOrUpdate(record.Id, provider, (_, existing) => IsBuiltFrom(existing, record) ? existing : provider);
    }

    /// <summary>Whether a built provider is of this record: its version, and its creation, since a provider
    /// deleted and added again under its id starts again at version 1.</summary>
    private static bool IsBuiltFrom(SamlProvider provider, StoredSamlProvider record) =>
        provider.Stored is { } stored && stored.Version == record.Version && stored.CreatedAt == record.CreatedAt;

    /// <summary>An IdP moves to its next certificate by the time the current one lapses, and from then a
    /// certificate typed into the settings matches no response, with no change of configuration to point
    /// at. So its coming expiry is in the log from startup on. One read from the IdP's metadata is
    /// replaced when the IdP publishes the next.</summary>
    private static void WarnOfExpiry(SamlProvider provider, DateTimeOffset now, ILogger logger)
    {
        if (provider.ConfiguredIdpCertificate is not { } certificate)
            return;

        var expires = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        if (expires <= now)
            logger.LogWarning(
                "The IdpCertificate of SAML provider {Provider} expired on {Expires:u}. Put the IdP's new " +
                "certificate in AuthStack:Providers:{Provider}:IdpCertificate, or use MetadataUrl so it is read " +
                "from the IdP.",
                provider.Id, expires, provider.Id);
        else if (expires - now <= CertificateWarning)
            logger.LogWarning(
                "The IdpCertificate of SAML provider {Provider} expires on {Expires:u}, in {Days} days. Put the " +
                "IdP's new certificate in AuthStack:Providers:{Provider}:IdpCertificate before then, or use " +
                "MetadataUrl so it is read from the IdP.",
                provider.Id, expires, (int)(expires - now).TotalDays, provider.Id);
    }
}
