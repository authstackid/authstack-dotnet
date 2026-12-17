using AuthStackId.AuthStack.Providers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>Stops the app at startup when an entry of the settings has a client id and secret and nothing
/// signs anyone in with it, such as one with a mistyped <c>Type</c>.</summary>
/// <remarks>
/// <para>
/// <c>AddAuthStack</c> builds no provider for such an entry, and the app may register one itself under the
/// entry's id, at any point after. So the check runs at startup, when the container is complete, and asks
/// the registered providers for their names.
/// </para>
/// <para>
/// An entry without a client id and secret is left alone: a setting that only some environments fill in.
/// </para>
/// </remarks>
internal sealed class UnservedProviderStartupCheck(
    IOptions<AuthStackOptions> options, IServiceScopeFactory scopes) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        var unbuilt = options.Value.Providers
            .Where(p => p.Value.IsConfigured && !AuthStackOptionsValidator.IsRegisteredProvider(p.Key, p.Value))
            .ToList();
        if (unbuilt.Count == 0)
            return;

        // Providers are built here only when an entry needs one of them. A scope, since an app's own may be scoped.
        await using var scope = scopes.CreateAsyncScope();
        var registered = scope.ServiceProvider.GetServices<IAuthStackOAuthProvider>()
            .Select(provider => provider.Name)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var errors = unbuilt
            .Where(p => !registered.Contains(p.Key))
            .OrderBy(p => p.Key, StringComparer.Ordinal)
            .Select(p => Error(p.Key, p.Value))
            .ToList();
        if (errors.Count > 0)
            throw new OptionsValidationException(AuthStackOptions.SectionName, typeof(AuthStackOptions), errors);
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    private static string Error(string id, ProviderEntry entry)
    {
        var type = entry.Type.Length > 0 ? $"its Type is '{entry.Type}'" : "it has no Type";
        return
            $"AuthStack:Providers:{id} has a client id and secret, but nothing signs anyone in with it: {type}. " +
            "AuthStack has a provider for the ids google, github and microsoft, and for an entry of Type \"oidc\" " +
            $"or \"saml\". Set such a Type, register an IAuthStackOAuthProvider named '{id}', or remove the entry.";
    }
}
