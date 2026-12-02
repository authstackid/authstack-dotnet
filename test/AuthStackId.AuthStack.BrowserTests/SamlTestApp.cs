using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Extensions;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.BrowserTests;

/// <summary>An app on Kestrel at <see cref="Url"/> with a SAML provider in its settings for the Keycloak
/// client a test signs in through, set up from the realm's metadata URL, the sign-in and callback pages the
/// tests read, and the admin area, which reads the record of attempts and adds providers. Ann has an
/// account; Bob doesn't.</summary>
/// <remarks>
/// One provider in the settings at a time: Keycloak's people are all in <c>acme.test</c>, and a domain
/// belongs to one provider.
/// </remarks>
internal sealed class SamlTestApp : IAsyncDisposable
{
    /// <summary>The port the realm's clients send their responses to.</summary>
    public const string Url = "http://localhost:5299";

    /// <summary>Keycloak's clients: a signed response, a signed assertion, and a persistent NameID with the
    /// address in an attribute.</summary>
    public static readonly string[] Clients = ["kc-response", "kc-assertion", "kc-persistent"];

    /// <summary>A provider whose IdP app, Keycloak's <c>kc-elsewhere</c> client, is set up under another
    /// entity ID than the provider's: its responses name another audience.</summary>
    public const string WrongAudience = "kc-audience";

    /// <summary>The provider the admin API adds. Keycloak's client for it is the app's own entity ID, which a
    /// provider added in the admin area takes from <c>AuthStack:Saml</c>.</summary>
    public const string Stored = "kc-stored";

    /// <summary>The domain of Keycloak's people.</summary>
    public const string Domain = "acme.test";

    private readonly WebApplication _app;

    private SamlTestApp(WebApplication app, RecordingLoggerProvider logs)
    {
        _app = app;
        Logs = logs;
    }

    /// <summary>What AuthStack logged, for a test that checks which way a sign-in went.</summary>
    public RecordingLoggerProvider Logs { get; }

    /// <summary>Starts the app.</summary>
    /// <param name="provider">The provider of the settings, one of <see cref="Clients"/> or
    /// <see cref="WrongAudience"/>; null for none.</param>
    public static async Task<SamlTestApp> StartAsync(string? provider)
    {
        var config = new Dictionary<string, string?>
        {
            ["AuthStack:JwtSecret"] = "browser-test-secret-at-least-32-chars!!",
            ["AuthStack:JwtIssuer"] = "browser-test",
            ["AuthStack:BackendUrl"] = Url,
            ["AuthStack:FrontendUrl"] = Url,
            ["AuthStack:Saml:SpEntityId"] = Url,
        };
        if (provider is not null)
        {
            var entry = $"AuthStack:Providers:{provider}";
            config[$"{entry}:Type"] = "saml";
            config[$"{entry}:SpEntityId"] = $"{Url}/saml/{provider}";
            config[$"{entry}:MetadataUrl"] = KeycloakServer.MetadataUrl;
            config[$"{entry}:EmailDomains:0"] = Domain;
            if (provider == "kc-persistent")
                config[$"{entry}:NameIdFormat"] = "persistent";
        }

        var logs = new RecordingLoggerProvider();
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls(Url);
        builder.Configuration.AddInMemoryCollection(config);
        builder.Logging.ClearProviders();
        builder.Logging.AddProvider(logs);
        builder.Logging.SetMinimumLevel(LogLevel.Debug);
        builder.Services.AddAuthStack(builder.Configuration)
            .AddInMemoryStores()
            .AddAdmin(admin => admin.AllowAccess(_ => ValueTask.FromResult(true)));

        var app = builder.Build();
        var pages = Path.Combine(AppContext.BaseDirectory, "wwwroot");
        app.MapGet("/sign-in", () => Results.File(Path.Combine(pages, "sign-in.html"), "text/html"));
        app.MapGet("/auth/callback", () => Results.File(Path.Combine(pages, "callback.html"), "text/html"));
        app.MapOAuthRoutes();
        await app.StartAsync();

        var now = DateTimeOffset.UtcNow.ToString("O");
        await app.Services.GetRequiredService<IAuthStackUserStore>().CreateAsync(new AuthStackUser
        {
            UserId = "ann",
            Email = "ann@acme.test",
            Name = "Ann Example",
            CreatedAt = now,
            LastLoginAt = now,
        });
        return new SamlTestApp(app, logs);
    }

    /// <summary>The attempt a reference names, as the admin area's SAML page finds it.</summary>
    public async Task<JsonElement> FindAttemptAsync(string provider, string reference)
    {
        using var client = AdminClient();
        return await client.GetFromJsonAsync<JsonElement>($"/authstack/admin/api/saml/providers/{provider}/attempts/{reference}");
    }

    /// <summary>Adds <see cref="Stored"/> through the admin API, as the add form does: set up from the realm's
    /// metadata URL, which the save fetches, for <see cref="Domain"/>.</summary>
    public async Task AddStoredProviderAsync()
    {
        using var client = AdminClient();
        var response = await client.PostAsJsonAsync("/authstack/admin/api/saml/providers", new
        {
            id = Stored,
            name = "Acme (Keycloak)",
            metadataUrl = KeycloakServer.MetadataUrl,
            emailDomains = new[] { Domain },
        });
        Assert.True(response.IsSuccessStatusCode, await response.Content.ReadAsStringAsync());
    }

    private HttpClient AdminClient()
    {
        using var scope = _app.Services.CreateScope();
        var token = scope.ServiceProvider.GetRequiredService<IAuthService>()
            .IssueAccessToken(new AuthStackUser { UserId = "admin", Email = "admin@acme.test", Name = "Admin" });
        var client = new HttpClient { BaseAddress = new Uri(Url) };
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}
