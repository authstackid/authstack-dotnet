using AuthStackId.AuthStack.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Saml;

/// <summary>The one place every SAML route, <c>/providers</c> and <c>/oauth/login</c>'s forwarding find
/// a SAML provider. Filled from the entries of type <c>saml</c> in <see cref="AuthStackOptions.Providers"/>.</summary>
/// <remarks>
/// Lookups are asynchronous so that a second source, providers kept in a store and edited in the admin
/// area, can be read here too without changing any caller. Nothing else may look a SAML provider up on
/// its own. Ids are compared without regard to case, as configuration keys are.
/// </remarks>
internal sealed class SamlProviders
{
    /// <summary>How close to its expiry a configured IdP certificate is warned about at startup.</summary>
    internal static readonly TimeSpan CertificateWarning = TimeSpan.FromDays(30);

    private readonly Dictionary<string, SamlProvider> _fromSettings;

    public SamlProviders(
        IOptions<AuthStackOptions> options, IHttpClientFactory http, TimeProvider time, ILogger<SamlProviders> logger)
    {
        _fromSettings = options.Value.Providers
            .Where(entry => entry.Value.IsSaml)
            .ToDictionary(
                entry => entry.Key,
                entry => new SamlProvider(entry.Key, entry.Value, http, time, logger),
                StringComparer.OrdinalIgnoreCase);

        foreach (var provider in _fromSettings.Values)
            WarnOfExpiry(provider, time.GetUtcNow(), logger);
    }

    /// <summary>The SAML provider with this id, or null when there is none.</summary>
    public Task<SamlProvider?> FindAsync(string id, CancellationToken cancellationToken = default) =>
        Task.FromResult(_fromSettings.GetValueOrDefault(id));

    /// <summary>Every SAML provider, in the order the settings list them.</summary>
    public Task<IReadOnlyList<SamlProvider>> ListAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<SamlProvider>>(_fromSettings.Values.ToList());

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
