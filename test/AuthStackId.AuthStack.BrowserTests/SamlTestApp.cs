using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Extensions;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.BrowserTests;

/// <summary>An app on Kestrel at <see cref="Url"/> with a SAML provider for each Keycloak client, set up
/// from the realm's metadata URL, and the callback page the tests read. Ann has an account; Bob doesn't.</summary>
internal sealed class SamlTestApp : IAsyncDisposable
{
    /// <summary>The port the realm's clients send their responses to.</summary>
    public const string Url = "http://localhost:5299";

    /// <summary>Keycloak's clients: a signed response, a signed assertion, and a persistent NameID with the
    /// address in an attribute.</summary>
    public static readonly string[] Clients = ["kc-response", "kc-assertion", "kc-persistent"];

    private readonly WebApplication _app;

    private SamlTestApp(WebApplication app, RecordingLoggerProvider logs)
    {
        _app = app;
        Logs = logs;
    }

    /// <summary>What AuthStack logged, for a test that checks which way a sign-in went.</summary>
    public RecordingLoggerProvider Logs { get; }

    public static async Task<SamlTestApp> StartAsync()
    {
        var config = new Dictionary<string, string?>
        {
            ["AuthStack:JwtSecret"] = "browser-test-secret-at-least-32-chars!!",
            ["AuthStack:JwtIssuer"] = "browser-test",
            ["AuthStack:BackendUrl"] = Url,
            ["AuthStack:FrontendUrl"] = Url,
        };
        foreach (var client in Clients)
        {
            var entry = $"AuthStack:Providers:{client}";
            config[$"{entry}:Type"] = "saml";
            config[$"{entry}:SpEntityId"] = $"{Url}/saml/{client}";
            config[$"{entry}:MetadataUrl"] = KeycloakServer.MetadataUrl;
            config[$"{entry}:EmailDomains:0"] = "acme.test";
        }
        config["AuthStack:Providers:kc-persistent:NameIdFormat"] = "persistent";

        var logs = new RecordingLoggerProvider();
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls(Url);
        builder.Configuration.AddInMemoryCollection(config);
        builder.Logging.ClearProviders();
        builder.Logging.AddProvider(logs);
        builder.Logging.SetMinimumLevel(LogLevel.Debug);
        builder.Services.AddAuthStack(builder.Configuration).AddInMemoryStores();

        var app = builder.Build();
        var page = Path.Combine(AppContext.BaseDirectory, "wwwroot", "callback.html");
        app.MapGet("/auth/callback", () => Results.File(page, "text/html"));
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

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}
