using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Endpoints;

public class AdminConfigEndpointsTests
{
    private static string Fingerprint(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)))[..8].ToLowerInvariant();

    private static readonly Dictionary<string, string?> ProviderConfig = new()
    {
        ["AuthStack:Providers:github:Type"] = "oauth",
        ["AuthStack:Providers:github:ClientId"] = "gh-client-id",
        ["AuthStack:Providers:github:ClientSecret"] = "gh-secret-value",

        ["AuthStack:Providers:microsoft:Type"] = "oidc",
        ["AuthStack:Providers:microsoft:ClientId"] = "ms-client-id",
        ["AuthStack:Providers:microsoft:ClientSecret"] = "ms-secret-value",
        ["AuthStack:Providers:microsoft:Tenant"] = "common",
        ["AuthStack:Providers:microsoft:EmailTrust:0"] = "DomainOwnerVerified",
        ["AuthStack:Providers:microsoft:EmailTrust:1"] = "TenantRestricted",

        // Present in config (so it shows up at all) but never given credentials — the
        // "someone started wiring this up and stopped" case.
        ["AuthStack:Providers:google:Type"] = "oidc",

        // Credentials set, but an id AuthStack doesn't know and a Type that isn't "oidc" either —
        // ServiceCollectionExtensions silently skips registering it. The "configured, but never
        // came alive" case this feature exists to catch.
        ["AuthStack:Providers:bogus-provider:Type"] = "oauth",
        ["AuthStack:Providers:bogus-provider:ClientId"] = "bogus-client-id",
        ["AuthStack:Providers:bogus-provider:ClientSecret"] = "bogus-secret-value",
    };

    private static async Task<TestWebApp> CreateAsync(bool includeMagicLink = false) =>
        await TestWebApp.CreateAsync(
            admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)),
            includeMagicLink: includeMagicLink,
            extraConfig: ProviderConfig);

    private static JsonElement FindProvider(JsonElement providers, string id) =>
        providers.EnumerateArray().Single(p => p.GetProperty("id").GetString() == id);

    [Fact]
    public async Task GetConfig_ConfiguredOAuthProvider_ReturnsClientIdAndSecretFingerprint()
    {
        await using var web = await CreateAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/config");
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        var github = FindProvider(body.GetProperty("providers"), "github");

        Assert.Equal("oauth", github.GetProperty("type").GetString());
        Assert.True(github.GetProperty("configured").GetBoolean());
        Assert.True(github.GetProperty("registered").GetBoolean());
        Assert.Equal("gh-client-id", github.GetProperty("clientId").GetString());
        Assert.Equal(Fingerprint("gh-secret-value"), github.GetProperty("clientSecretFingerprint").GetString());
        Assert.True(github.GetProperty("tenant").ValueKind is JsonValueKind.Null);
    }

    [Fact]
    public async Task GetConfig_SamlProvider_IsConfiguredAndRegistered()
    {
        // A SAML entry has no client id or secret, and startup refuses one that can't be built.
        using var idp = SamlTestIdp.Create();
        await using var web = await TestWebApp.CreateAsync(
            admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)),
            extraConfig: idp.Settings());
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var body = await web.Client.GetFromJsonAsync<JsonElement>("/authstack/admin/api/config");
        var acme = FindProvider(body.GetProperty("providers"), "acme");

        Assert.Equal("saml", acme.GetProperty("type").GetString());
        Assert.True(acme.GetProperty("configured").GetBoolean());
        Assert.True(acme.GetProperty("registered").GetBoolean());
    }

    [Fact]
    public async Task GetConfig_SamlProvider_IsTypedSamlWhateverTheCaseOfItsSetting()
    {
        // The type is read without regard to case, and the admin page links a SAML provider by it.
        using var idp = SamlTestIdp.Create();
        var settings = idp.Settings();
        settings["AuthStack:Providers:acme:Type"] = "SAML";
        await using var web = await TestWebApp.CreateAsync(
            admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)),
            extraConfig: settings);
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var body = await web.Client.GetFromJsonAsync<JsonElement>("/authstack/admin/api/config");

        Assert.Equal("saml", FindProvider(body.GetProperty("providers"), "acme").GetProperty("type").GetString());
    }

    [Fact]
    public async Task GetConfig_NeverReturnsTheRawClientSecret()
    {
        await using var web = await CreateAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/config");
        var raw = await response.Content.ReadAsStringAsync();

        Assert.DoesNotContain("gh-secret-value", raw);
        Assert.DoesNotContain("ms-secret-value", raw);
    }

    [Fact]
    public async Task GetConfig_OidcProvider_ReturnsTenant()
    {
        await using var web = await CreateAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/config");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        var microsoft = FindProvider(body.GetProperty("providers"), "microsoft");

        Assert.Equal("oidc", microsoft.GetProperty("type").GetString());
        Assert.Equal("common", microsoft.GetProperty("tenant").GetString());
        Assert.True(microsoft.GetProperty("registered").GetBoolean());
        Assert.Equal(Fingerprint("ms-secret-value"), microsoft.GetProperty("clientSecretFingerprint").GetString());
    }

    [Fact]
    public async Task GetConfig_ProviderWithoutCredentials_ReturnsNotConfiguredAndNoFingerprint()
    {
        await using var web = await CreateAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/config");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        var google = FindProvider(body.GetProperty("providers"), "google");

        Assert.False(google.GetProperty("configured").GetBoolean());
        Assert.False(google.GetProperty("registered").GetBoolean());
        Assert.True(google.GetProperty("clientSecretFingerprint").ValueKind is JsonValueKind.Null);
    }

    [Fact]
    public async Task GetConfig_ConfiguredButUnrecognizedType_ReturnsConfiguredButNotRegistered()
    {
        // Credentials alone don't make a provider live — ServiceCollectionExtensions only wires one
        // up for a known id or Type "oidc". This is the gap between "looks set up" and "actually is".
        await using var web = await CreateAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/config");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        var bogus = FindProvider(body.GetProperty("providers"), "bogus-provider");

        Assert.True(bogus.GetProperty("configured").GetBoolean());
        Assert.False(bogus.GetProperty("registered").GetBoolean());
    }

    [Fact]
    public async Task GetConfig_ReturnsSessionAndTokenSettings()
    {
        await using var web = await CreateAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/config");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        var settings = body.GetProperty("settings");

        // Matches the defaults TestWebApp.CreateAsync configures — see its configValues.
        Assert.Equal("test-issuer", settings.GetProperty("jwtIssuer").GetString());
        Assert.Equal(15, settings.GetProperty("accessTokenMinutes").GetInt32());
        Assert.Equal(43200, settings.GetProperty("sessionIdleMinutes").GetInt32());
        Assert.True(settings.GetProperty("sessionAbsoluteMinutes").ValueKind is JsonValueKind.Null);
        Assert.Equal(10, settings.GetProperty("rotationGraceSeconds").GetInt32());
        Assert.Equal("Web", settings.GetProperty("flows").GetString());
        Assert.Equal("http://localhost:5173", settings.GetProperty("frontendUrl").GetString());
        Assert.Equal(0, settings.GetProperty("sites").GetArrayLength());
        Assert.False(settings.GetProperty("useHashCallback").GetBoolean());
        Assert.Equal("auth_rt", settings.GetProperty("refreshCookieName").GetString());
    }

    [Fact]
    public async Task GetConfig_ExcludesMagicLink()
    {
        // magic-link shares the Providers dictionary but has no client id/secret of its own — its
        // real settings (FromAddress, Sender) live on a different options type entirely.
        await using var web = await CreateAsync(includeMagicLink: true);
        web.UseBearerToken(await web.IssueAdminTokenAsync());

        var response = await web.Client.GetAsync("/authstack/admin/api/config");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        var ids = body.GetProperty("providers").EnumerateArray().Select(p => p.GetProperty("id").GetString());

        Assert.DoesNotContain("magic-link", ids);
    }

    [Fact]
    public async Task GetConfig_NoToken_ReturnsUnauthorized()
    {
        await using var web = await CreateAsync();

        var response = await web.Client.GetAsync("/authstack/admin/api/config");

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
