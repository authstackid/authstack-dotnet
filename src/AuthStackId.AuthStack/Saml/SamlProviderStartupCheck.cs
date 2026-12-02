using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Saml;

/// <summary>Stops the app at startup when an entry of the settings has the id of a SAML provider added in
/// the admin area, or a SAML entry lists a domain one of them lists, naming both.</summary>
/// <remarks>
/// <para>
/// The admin area refuses an id or a domain the settings have when a provider is saved, but an entry added
/// to the settings later is only met here. Ids and domains are unique across both sources: a lookup asks
/// the settings first and would never find the stored provider, and sign-in by address picks the provider
/// by its domain, so either IdP could sign in that domain's people.
/// </para>
/// <para>
/// A store that can't be read is logged, and the app starts: the check couldn't be made, and the settings'
/// providers work without it, still found first.
/// </para>
/// </remarks>
internal sealed class SamlProviderStartupCheck(
    SamlProviders providers, IOptions<AuthStackOptions> options, ILogger<SamlProviderStartupCheck> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (providers.Store is not { } store)
            return;

        IReadOnlyList<StoredSamlProvider> stored;
        try
        {
            stored = await store.ListAsync(cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(
                ex, "Could not read the SAML providers added in the admin area, so they weren't checked against the " +
                    "settings at startup. The settings' providers are found first either way");
            return;
        }

        var conflicts = Conflicts(stored, options.Value.Providers).ToList();
        if (conflicts.Count > 0)
            throw new OptionsValidationException(AuthStackOptions.SectionName, typeof(AuthStackOptions), conflicts);
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>Each entry of the settings that has a stored provider's id, and each domain a SAML entry
    /// and a stored provider both list.</summary>
    internal static IEnumerable<string> Conflicts(
        IReadOnlyList<StoredSamlProvider> stored, IReadOnlyDictionary<string, ProviderEntry> settings)
    {
        const string fix =
            "Change the entry in the settings; the provider added in the admin area can be deleted there once the app starts.";
        foreach (var provider in stored.OrderBy(p => p.Id, StringComparer.Ordinal))
        {
            var clash = settings.Keys.FirstOrDefault(key => key.Equals(provider.Id, StringComparison.OrdinalIgnoreCase));
            if (clash is not null)
            {
                yield return
                    $"AuthStack:Providers:{clash} has the id of SAML provider '{provider.Id}' ({provider.Name}), which " +
                    $"was added in the admin area. An id belongs to one provider. {fix}";
                continue;
            }

            var domains = SamlEmailDomains.Of(provider.EmailDomains);
            foreach (var (id, entry) in settings.Where(s => s.Value.IsSaml))
            {
                foreach (var domain in SamlEmailDomains.Of(entry.EmailDomains).Where(domains.Contains).Order(StringComparer.Ordinal))
                    yield return
                        $"AuthStack:Providers:{id}:EmailDomains lists '{domain}', which SAML provider '{provider.Id}' " +
                        $"({provider.Name}), added in the admin area, also lists. A domain belongs to one SAML " +
                        $"provider: sign-in by address picks the provider by its domain. {fix}";
            }
        }
    }
}
