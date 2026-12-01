using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Email;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Extensions;
using AuthStackId.AuthStack.Hooks;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>Builds an in-memory ASP.NET Core test host with AuthStackId.AuthStack configured.</summary>
public class TestWebApp : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly CookieHandler _cookieHandler;
    private readonly string _prefix;
    private readonly OpenApiSpec? _spec;

    public HttpClient Client { get; }

    /// <summary>Shared hooks instance — registered as singleton so all scopes share it.</summary>
    public TestAuthHooks Hooks { get; }

    /// <summary>Shared provider instance — registered as singleton so tests can configure it.</summary>
    public TestOAuthProvider Provider { get; }

    /// <summary>Non-null only when created with includeMagicLink: true — the sender AddAuthStack
    /// would otherwise wire up for real (SMTP/SES) is replaced with this recording double.</summary>
    public TestEmailSender? EmailSender { get; }

    private TestWebApp(
        WebApplication app, HttpClient client, CookieHandler cookieHandler, string prefix, OpenApiSpec? spec,
        TestAuthHooks hooks, TestOAuthProvider provider, TestEmailSender? emailSender)
    {
        _app = app;
        Client = client;
        _cookieHandler = cookieHandler;
        _prefix = prefix;
        _spec = spec;
        Hooks = hooks;
        Provider = provider;
        EmailSender = emailSender;
    }

    public static async Task<TestWebApp> CreateAsync(
        AuthFlows flows = AuthFlows.Web,
        bool includeTestProvider = true,
        bool useHashCallback = false,
        int sessionIdleMinutes = 43200,
        int? sessionAbsoluteMinutes = null,
        int? rotationGraceSeconds = null,
        Action<AdminOptions>? admin = null,
        bool includeMagicLink = false,
        bool includePasskeys = false,
        IReadOnlyDictionary<string, string?>? extraConfig = null,
        Action<IServiceCollection>? services = null,
        string prefix = "authstack",
        CapturingLoggerProvider? logs = null,
        Action<WebApplication>? configureApp = null)
    {
        var hooks = new TestAuthHooks();
        var provider = new TestOAuthProvider();
        var emailSender = includeMagicLink ? new TestEmailSender() : null;

        var configValues = new Dictionary<string, string?>
        {
            ["AuthStack:JwtSecret"] = "test-secret-must-be-at-least-32-chars!!",
            ["AuthStack:JwtIssuer"] = "test-issuer",
            ["AuthStack:AccessTokenMinutes"] = "15",
            ["AuthStack:SessionIdleMinutes"] = sessionIdleMinutes.ToString(),
            ["AuthStack:Flows"] = flows.ToString(),
            // The test server's own address, as Client sees it. Required with magic links or an
            // OAuth provider, the test provider included.
            ["AuthStack:BackendUrl"] = "http://localhost",
            ["AuthStack:FrontendUrl"] = "http://localhost:5173",
            ["AuthStack:UseHashCallback"] = useHashCallback ? "true" : "false",
            // Silent unless a test asked to capture the logs, and then everything, Trace included:
            // the lines that matter most for what they leak are the Debug ones.
            ["Logging:LogLevel:Default"] = logs is null ? "None" : "Trace",
        };
        if (sessionAbsoluteMinutes.HasValue)
            configValues["AuthStack:SessionAbsoluteMinutes"] = sessionAbsoluteMinutes.Value.ToString();
        if (rotationGraceSeconds.HasValue)
            configValues["AuthStack:RotationGraceSeconds"] = rotationGraceSeconds.Value.ToString();
        if (includeMagicLink)
        {
            // FromAddress alone makes MagicLinkOptions.IsConfigured true; Sender:Host only needs to
            // pass AddAuthStack's own startup guard — the real SmtpEmailSender it registers is
            // swapped out for TestEmailSender below before anything tries to connect with it.
            configValues["AuthStack:Providers:magic-link:FromAddress"] = "noreply@example.com";
            configValues["AuthStack:Providers:magic-link:Sender:Type"] = "smtp";
            configValues["AuthStack:Providers:magic-link:Sender:Host"] = "smtp.example.com";
        }
        if (includePasskeys)
        {
            // The origin defaults to FrontendUrl above, http://localhost:5173 — TestAuthenticator's default.
            configValues["AuthStack:Providers:passkey:RelyingPartyId"] = "localhost";
            configValues["AuthStack:Providers:passkey:RelyingPartyName"] = "Test App";
        }
        if (extraConfig is not null)
            foreach (var (key, value) in extraConfig)
                configValues[key] = value;

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(configValues)
            .Build();

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Configuration.AddConfiguration(config);
        builder.Logging.ClearProviders();
        builder.Logging.SetMinimumLevel(logs is null ? LogLevel.None : LogLevel.Trace);
        if (logs is not null)
            builder.Logging.AddProvider(logs);

        var authStackBuilder = builder.Services
            .AddAuthStack(builder.Configuration)
            .AddInMemoryStores();
        if (admin is not null)
            authStackBuilder.AddAdmin(admin);

        // Override NullAuthStackHooks with our singleton so all scopes share it
        builder.Services.AddSingleton<IAuthStackHooks>(hooks);

        if (includeTestProvider)
            builder.Services.AddSingleton<IAuthStackOAuthProvider>(provider);

        if (emailSender is not null)
            builder.Services.AddScoped<IEmailSender>(_ => emailSender);

        services?.Invoke(builder.Services);

        var app = builder.Build();
        // Says which route answered, for SpecCheckingHandler. First, so that it runs right after
        // routing has picked the endpoint, and before anything else can answer.
        app.Use((context, next) =>
        {
            if (context.GetEndpoint() is RouteEndpoint endpoint)
                context.Response.Headers[SpecCheckingHandler.RouteHeader] = endpoint.RoutePattern.RawText;
            return next(context);
        });
        configureApp?.Invoke(app);
        app.MapOAuthRoutes(prefix);
        await app.StartAsync();

        var spec = OpenApiSpec.Current;
        var cookieHandler = new CookieHandler(CheckedHandler(app.GetTestServer().CreateHandler(), spec, prefix));
        var client = new HttpClient(cookieHandler) { BaseAddress = new Uri("http://localhost") };
        return new TestWebApp(app, client, cookieHandler, prefix, spec, hooks, provider, emailSender);
    }

    /// <summary>Every response a test gets is checked against the endpoint contract, when it is on
    /// this machine; see <see cref="OpenApiSpec.Current"/>.</summary>
    private static HttpMessageHandler CheckedHandler(HttpMessageHandler server, OpenApiSpec? spec, string prefix) =>
        spec is null ? server : new SpecCheckingHandler(server, spec, prefix);

    public IServiceScope GetServiceScope() => _app.Services.CreateScope();

    /// <summary>Every route the app serves, AuthStack's and the app's own.</summary>
    public IReadOnlyList<RouteEndpoint> Routes =>
        ((IEndpointRouteBuilder)_app).DataSources.SelectMany(source => source.Endpoints).OfType<RouteEndpoint>().ToList();

    /// <summary>A client with no cookie jar whose responses are not checked against the endpoint
    /// contract: for a test that sends every route requests no real caller would, and cares about a
    /// header on the answer, whatever it is.</summary>
    public HttpClient CreateUncheckedClient() =>
        new(_app.GetTestServer().CreateHandler()) { BaseAddress = new Uri("http://localhost") };

    /// <summary>A client of the same server with no cookie jar: someone else's machine, holding
    /// none of the cookies the browser behind <see cref="Client"/> collected.</summary>
    public HttpClient CreateBareClient() =>
        new(CheckedHandler(_app.GetTestServer().CreateHandler(), _spec, _prefix)) { BaseAddress = new Uri("http://localhost") };

    /// <summary>Returns the current refresh token value stored in the cookie jar.</summary>
    public string? GetRefreshToken() => _cookieHandler.GetCookieValue("auth_rt");

    /// <summary>Overrides the refresh token cookie — useful for testing token rotation rejection.</summary>
    public void SetRefreshToken(string value) => _cookieHandler.SetCookieValue("auth_rt", value);

    /// <summary>The name of the CSRF binding cookie of the sign-in whose state token this is: its
    /// sign-in has a cookie of its own, named after the state's id.</summary>
    public static string CsrfCookieNameFor(string stateToken) =>
        AuthCookies.CsrfCookieName(
            new AuthStackOptions(),
            new JwtSecurityTokenHandler().ReadJwtToken(stateToken).Claims.First(c => c.Type == "nonce").Value);

    /// <summary>Seeds the CSRF binding cookie of the sign-in whose state token this is — mirrors what
    /// /login sets so tests that bypass /login can still call /callback with a valid CSRF-bound state.</summary>
    public void SetCsrfCookie(string stateToken, string value) =>
        _cookieHandler.SetCookieValue(CsrfCookieNameFor(stateToken), value);

    /// <summary>The CSRF binding cookie of the sign-in whose state token this is, or null — /callback
    /// deletes it.</summary>
    public string? GetCsrfCookie(string stateToken) => _cookieHandler.GetCookieValue(CsrfCookieNameFor(stateToken));

    /// <summary>The registration cookie currently in the jar, or null — /register deletes it.</summary>
    public string? GetRegistrationCookie() => _cookieHandler.GetCookieValue("auth_registration");

    /// <summary>Removes the CSRF binding cookie of the sign-in whose state token this is — use to simulate
    /// a missing-cookie scenario.</summary>
    public void ClearCsrfCookie(string stateToken) => _cookieHandler.ClearCookie(CsrfCookieNameFor(stateToken));

    /// <summary>POST /exchange as the frontend makes it: the nonce, and for an extension its PKCE
    /// verifier, in the body. Neither goes in a query string, where a request log would write it out.</summary>
    public Task<HttpResponseMessage> ExchangeAsync(string nonce, string? verifier = null) =>
        Client.PostAsJsonAsync("/authstack/exchange", new { state = nonce, verifier });

    /// <summary>The nonce a sign-in's redirect to the frontend carries. It has to be in the URL fragment:
    /// a query string is written to the request log of any host that logs requests.</summary>
    public static string NonceFrom(HttpResponseMessage redirect)
    {
        var url = redirect.Headers.Location!.ToString();
        var hash = url.IndexOf('#');
        Assert.True(hash >= 0, $"The nonce must be in the URL fragment: {url}");
        Assert.DoesNotContain("nonce=", url[..hash]);
        return Uri.UnescapeDataString(Regex.Match(url[hash..], "nonce=([^&]+)").Groups[1].Value);
    }

    /// <summary>The secret in the registration cookie a callback sets for a new person: the browser's half
    /// of the key their pending registration is kept under. For a client that has no cookie jar.</summary>
    public static string RegistrationCookieFrom(HttpResponseMessage callback)
    {
        var header = callback.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("auth_registration=", StringComparison.Ordinal));
        return header.Split(';')[0]["auth_registration=".Length..];
    }

    /// <summary>The token in the link of a magic-link email. It has to be in the URL fragment, for the
    /// same reason as a nonce.</summary>
    public static string TokenFrom(string html)
    {
        Assert.DoesNotContain("?token=", html);
        Assert.DoesNotContain("&token=", html);
        var match = Regex.Match(html, "#token=([^&\"<\\s]+)");
        Assert.True(match.Success, "The magic link must carry its token in the URL fragment.");
        return Uri.UnescapeDataString(match.Groups[1].Value);
    }

    /// <summary>The whole link of a magic-link email, up to and including its token: which frontend it
    /// opens is what a test of the link's address checks.</summary>
    public static string LinkFrom(string html)
    {
        var match = Regex.Match(html, "https?://[^\"<\\s]+#token=[^&\"<\\s]+");
        Assert.True(match.Success, "The magic-link email must carry a link with its token in the URL fragment.");
        return match.Value;
    }

    /// <summary>Creates a CSRF-bound state JWT and seeds the matching cookie in the jar —
    /// the same two-step setup that /login performs, usable from any test that needs to call /callback.</summary>
    public string CreateTestState(string provider = "test")
    {
        using var scope = GetServiceScope();
        var auth = scope.ServiceProvider.GetRequiredService<IAuthService>();
        var csrfRaw = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace("+", "-").Replace("/", "_").TrimEnd('=');
        var csrfHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(csrfRaw))).ToLowerInvariant();
        var (state, _) = auth.CreateStateToken(provider, csrfHash: csrfHash);
        SetCsrfCookie(state, csrfRaw);
        return state;
    }

    /// <summary>Issues an admin-API bearer token directly, bypassing the full sign-in flow — the
    /// admin API validates tokens itself via IAuthService and needs no cookie or session.</summary>
    public async Task<string> IssueAdminTokenAsync(string userId = "admin-1", string email = "admin@example.com", string name = "Admin User")
    {
        using var scope = GetServiceScope();
        var auth = scope.ServiceProvider.GetRequiredService<IAuthService>();
        return auth.IssueAccessToken(new AuthStackUser { UserId = userId, Email = email, Name = name });
    }

    /// <summary>The state token in the redirect of <c>GET /oauth/login</c>: what anyone gets,
    /// without an account or a cookie.</summary>
    public async Task<string> GetLoginStateTokenAsync(string provider = "test")
    {
        using var client = CreateBareClient();
        var response = await client.GetAsync($"/{_prefix}/oauth/login?provider={provider}");
        var location = response.Headers.Location
            ?? throw new InvalidOperationException($"/oauth/login answered {response.StatusCode} with no redirect.");
        return System.Web.HttpUtility.ParseQueryString(location.Query)["state"]
            ?? throw new InvalidOperationException("The redirect of /oauth/login carries no state.");
    }

    /// <summary>Sets (or, with null, clears) the bearer token sent with every request from Client.</summary>
    public void UseBearerToken(string? token) =>
        Client.DefaultRequestHeaders.Authorization = token is null ? null : new AuthenticationHeaderValue("Bearer", token);

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}

/// <summary>DelegatingHandler that maintains a simple cookie jar for test requests.
/// Deliberately ignores Secure/Path/Domain restrictions so it works with the http test server.</summary>
internal sealed class CookieHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
{
    private readonly Dictionary<string, string> _jar = new(StringComparer.OrdinalIgnoreCase);

    public string? GetCookieValue(string name) =>
        _jar.TryGetValue(name, out var v) ? v : null;

    public void SetCookieValue(string name, string value) => _jar[name] = value;

    public void ClearCookie(string name) => _jar.Remove(name);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        if (_jar.Count > 0)
            request.Headers.Add("Cookie", string.Join("; ", _jar.Select(kv => $"{kv.Key}={kv.Value}")));

        var response = await base.SendAsync(request, ct);

        if (response.Headers.TryGetValues("Set-Cookie", out var setCookies))
        {
            foreach (var header in setCookies)
            {
                var first = header.Split(';')[0].Trim();
                var eq = first.IndexOf('=');
                if (eq <= 0) continue;
                var name = first[..eq];
                var value = first[(eq + 1)..];
                // max-age=0 means delete
                if (header.Contains("max-age=0", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(value))
                    _jar.Remove(name);
                else
                    _jar[name] = value;
            }
        }

        return response;
    }
}
