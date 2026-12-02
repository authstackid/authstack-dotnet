using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Net.Http.Json;
using System.Text.Json;
using System.Web;
using System.Xml;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Saml;

/// <summary>The SAML routes through the test host, against the test IdP: the login, the callback with its
/// refusals and the restart of an unrequested response, the metadata, and how the other routes see SAML.</summary>
public sealed class SamlEndpointTests : IDisposable
{
    private const string Login = "/authstack/saml/acme/login";
    private const string Frontend = "http://localhost:5173/auth/callback";

    private readonly SamlTestIdp _idp = SamlTestIdp.Create();

    public void Dispose() => _idp.Dispose();

    private Task<TestWebApp> AppAsync(
        Dictionary<string, string?>? settings = null,
        CapturingLoggerProvider? logs = null,
        Action<IServiceCollection>? services = null)
    {
        var config = _idp.Settings();
        foreach (var (key, value) in settings ?? [])
            config[key] = value;
        return TestWebApp.CreateAsync(extraConfig: config, logs: logs, services: services);
    }

    private static async Task<SentRequest> LoginAsync(TestWebApp web, string path = Login)
    {
        var response = await web.Client.GetAsync(path);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(SamlTestIdp.SsoUrl + "?", response.Headers.Location!.ToString());
        return SamlTestIdp.ReadRequest(response.Headers.Location!);
    }

    private static Task<HttpResponseMessage> PostAsync(HttpClient client, string encoded, string provider = SamlTestIdp.ProviderId) =>
        client.PostAsync(
            $"/authstack/saml/{provider}/callback",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = encoded }));

    private async Task<HttpResponseMessage> SignInAsync(TestWebApp web, SamlResponseOptions? options = null)
    {
        var request = await LoginAsync(web);
        return await PostAsync(web.Client, _idp.Response((options ?? new SamlResponseOptions()) with { InResponseTo = request.Id }));
    }

    private static void AssertFailure(HttpResponseMessage response, string code, string? reason = null, string? provider = SamlTestIdp.ProviderId)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!;
        Assert.StartsWith(Frontend + "?", location.ToString());
        var query = HttpUtility.ParseQueryString(location.Query);
        Assert.Equal(code, query["error"]);
        Assert.Equal(reason, query["reason"]);
        Assert.Equal(provider, query["provider"]);
        Assert.DoesNotContain("nonce", location.ToString());
    }

    private static string CookieHeader(HttpResponseMessage response, string namePrefix) =>
        response.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith(namePrefix, StringComparison.Ordinal));

    private static async Task SeedUserAsync(TestWebApp web, string email = "ann@acme.com", bool locked = false)
    {
        using var scope = web.GetServiceScope();
        var now = DateTimeOffset.UtcNow.ToString("O");
        await scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>().CreateAsync(new AuthStackUser
        {
            UserId = "user-ann", Email = email, Name = "Ann", CreatedAt = now, LastLoginAt = now,
            LockedAt = locked ? now : null,
        });
    }

    // ── Login ─────────────────────────────────────────────────────────────────

    [Fact]
    public async Task Login_sends_an_authn_request_for_this_sites_callback()
    {
        await using var web = await AppAsync();

        var request = await LoginAsync(web);

        Assert.StartsWith("_", request.Id);
        Assert.Equal(SamlTestIdp.CallbackUrl, request.AssertionConsumerServiceUrl);
        Assert.Equal("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST", request.ProtocolBinding);
        Assert.Equal(SamlTestIdp.EmailFormat, request.NameIdFormat);
        Assert.Equal(SamlTestIdp.SpEntityId, request.Issuer);
        Assert.Equal("", request.ForceAuthn);
        Assert.False(request.IsSigned);
        Assert.Null(request.RelayState);
    }

    [Fact]
    public async Task Login_sets_a_cross_site_csrf_cookie_on_the_callback_path_alone()
    {
        await using var web = await AppAsync();

        var response = await web.Client.GetAsync(Login);
        var request = SamlTestIdp.ReadRequest(response.Headers.Location!);

        var cookie = CookieHeader(response, AuthCookies.CsrfCookieName(new AuthStackOptions(), request.Id) + "=");
        Assert.Contains("samesite=none", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/authstack/saml/acme/callback", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("max-age=600", cookie, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Login_asks_for_a_persistent_name_id_and_a_fresh_sign_in_when_set()
    {
        await using var web = await AppAsync(new()
        {
            ["AuthStack:Providers:acme:NameIdFormat"] = "persistent",
            ["AuthStack:Providers:acme:ForceAuthn"] = "true",
        });

        var request = await LoginAsync(web);

        Assert.Equal(SamlTestIdp.PersistentFormat, request.NameIdFormat);
        Assert.Equal("true", request.ForceAuthn);
    }

    [Fact]
    public async Task Login_signs_the_request_when_set()
    {
        using var sp = SamlTestIdp.NewCertificate("CN=Test app");
        await using var web = await AppAsync(new()
        {
            ["AuthStack:Providers:acme:SignRequests"] = "true",
            ["AuthStack:Providers:acme:SpCertificate"] = sp.ExportCertificatePem(),
            ["AuthStack:Providers:acme:SpPrivateKey"] = sp.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem(),
        });

        var response = await web.Client.GetAsync(Login);

        Assert.True(SamlTestIdp.ReadRequest(response.Headers.Location!).IsSigned);
        Assert.Contains("SigAlg=", response.Headers.Location!.Query);
    }

    [Fact]
    public async Task Login_for_an_unknown_provider_redirects_with_provider_unknown()
    {
        await using var web = await AppAsync();

        var response = await web.Client.GetAsync("/authstack/saml/nobody/login");

        AssertFailure(response, AuthStackErrorCodes.ProviderUnknown, provider: null);
    }

    // ── Signing in ────────────────────────────────────────────────────────────

    [Fact]
    public async Task A_returning_person_is_signed_in()
    {
        await using var web = await AppAsync();
        await SeedUserAsync(web);

        var callback = await SignInAsync(web);
        var exchange = await web.ExchangeAsync(TestWebApp.NonceFrom(callback));

        var json = await exchange.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("ok", json.GetProperty("status").GetString());
        Assert.False(string.IsNullOrEmpty(json.GetProperty("accessToken").GetString()));
        Assert.Contains(web.Hooks.SignInCalls, call => call.Provider == SamlTestIdp.ProviderId && !call.IsNew);
    }

    [Fact]
    public async Task A_new_person_goes_through_registration()
    {
        await using var web = await AppAsync();

        var callback = await SignInAsync(web);
        Assert.NotNull(TestWebApp.RegistrationCookieFrom(callback));
        var nonce = TestWebApp.NonceFrom(callback);
        var exchange = await (await web.ExchangeAsync(nonce)).Content.ReadFromJsonAsync<JsonElement>();
        var register = await web.Client.PostAsJsonAsync("/authstack/register", new { state = nonce, name = "Ann" });

        Assert.Equal("registration_required", exchange.GetProperty("status").GetString());
        Assert.Equal("ann@acme.com", exchange.GetProperty("email").GetString());
        Assert.Equal("Ann Example", exchange.GetProperty("name").GetString());
        Assert.Equal(HttpStatusCode.OK, register.StatusCode);
        using var scope = web.GetServiceScope();
        var user = await scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>().GetByEmailAsync("ann@acme.com");
        Assert.NotNull(user);
    }

    [Fact]
    public async Task A_persistent_name_id_with_an_address_attribute_signs_in()
    {
        await using var web = await AppAsync();
        await SeedUserAsync(web);

        var callback = await SignInAsync(web, new SamlResponseOptions
        {
            NameId = "00u1abcd", NameIdFormat = SamlTestIdp.PersistentFormat,
            Attributes = new() { ["email"] = ["ann@acme.com"] },
        });

        Assert.Equal("ok", (await (await web.ExchangeAsync(TestWebApp.NonceFrom(callback))).Content
            .ReadFromJsonAsync<JsonElement>()).GetProperty("status").GetString());
    }

    [Fact]
    public async Task The_callback_deletes_the_csrf_cookie_of_its_request()
    {
        await using var web = await AppAsync();
        var request = await LoginAsync(web);

        var callback = await PostAsync(web.Client, _idp.Response(new SamlResponseOptions { InResponseTo = request.Id }));

        var cookie = CookieHeader(callback, AuthCookies.CsrfCookieName(new AuthStackOptions(), request.Id) + "=");
        Assert.Contains("expires=Thu, 01 Jan 1970", cookie, StringComparison.OrdinalIgnoreCase);
    }

    // ── Refusals ──────────────────────────────────────────────────────────────

    [Fact]
    public async Task A_response_used_twice_is_refused_with_state_replayed()
    {
        await using var web = await AppAsync();
        var request = await LoginAsync(web);
        var response = _idp.Response(new SamlResponseOptions { InResponseTo = request.Id });
        await PostAsync(web.Client, response);

        AssertFailure(await PostAsync(web.Client, response), AuthStackErrorCodes.StateReplayed);
    }

    [Fact]
    public async Task A_response_to_no_request_of_ours_is_refused_with_state_replayed()
    {
        await using var web = await AppAsync();

        var response = await PostAsync(web.Client, _idp.Response(new SamlResponseOptions { InResponseTo = "_never-sent" }));

        AssertFailure(response, AuthStackErrorCodes.StateReplayed);
    }

    [Fact]
    public async Task A_response_posted_from_another_browser_is_refused_with_csrf_missing()
    {
        await using var web = await AppAsync();
        var request = await LoginAsync(web);
        using var otherBrowser = web.CreateBareClient();

        var response = await PostAsync(otherBrowser, _idp.Response(new SamlResponseOptions { InResponseTo = request.Id }));

        AssertFailure(response, AuthStackErrorCodes.CsrfMissing);
    }

    [Fact]
    public async Task A_response_with_a_wrong_csrf_cookie_is_refused_with_csrf_invalid()
    {
        await using var web = await AppAsync();
        var request = await LoginAsync(web);
        using var client = web.CreateBareClient();
        client.DefaultRequestHeaders.Add("Cookie", $"{AuthCookies.CsrfCookieName(new AuthStackOptions(), request.Id)}=forged");

        var response = await PostAsync(client, _idp.Response(new SamlResponseOptions { InResponseTo = request.Id }));

        AssertFailure(response, AuthStackErrorCodes.CsrfInvalid);
    }

    [Fact]
    public async Task A_response_to_another_providers_request_is_refused()
    {
        // A domain belongs to one provider, so beta has its own.
        var beta = _idp.Settings("beta");
        beta["AuthStack:Providers:beta:EmailDomains:0"] = "beta.example";
        await using var web = await AppAsync(new(beta));
        var request = await LoginAsync(web);
        var forBeta = new SamlResponseOptions
        {
            InResponseTo = request.Id,
            Destination = "http://localhost/authstack/saml/beta/callback",
            Recipient = "http://localhost/authstack/saml/beta/callback",
        };

        var response = await PostAsync(web.Client, _idp.Response(forBeta), provider: "beta");

        AssertFailure(response, AuthStackErrorCodes.StateReplayed, provider: "beta");
    }

    public static TheoryData<string, SamlResponseOptions> SetupMistakes => new()
    {
        { ProviderSetupReasons.Audience, new SamlResponseOptions { Audience = "https://wrong.example.test" } },
        { ProviderSetupReasons.Recipient, new SamlResponseOptions { Recipient = "https://wrong.example.test/callback" } },
        { ProviderSetupReasons.Issuer, new SamlResponseOptions { Issuer = "https://other-idp.example.test" } },
        { ProviderSetupReasons.Signature, new SamlResponseOptions { SignAssertion = false } },
        { ProviderSetupReasons.Clock, new SamlResponseOptions { NotOnOrAfter = DateTimeOffset.UtcNow.AddMinutes(-10), NotBefore = DateTimeOffset.UtcNow.AddMinutes(-20) } },
        { ProviderSetupReasons.NameId, new SamlResponseOptions { NameIdFormat = SamlTestIdp.TransientFormat, NameId = "_tmp" } },
    };

    [Theory]
    [MemberData(nameof(SetupMistakes))]
    public async Task A_setup_mistake_redirects_with_provider_setup_error_and_its_reason(string reason, SamlResponseOptions options)
    {
        await using var web = await AppAsync();

        AssertFailure(await SignInAsync(web, options), AuthStackErrorCodes.ProviderSetupError, reason);
    }

    [Fact]
    public async Task A_persistent_name_id_without_an_address_is_a_name_id_mistake()
    {
        await using var web = await AppAsync();

        var response = await SignInAsync(web, new SamlResponseOptions
        {
            NameId = "00u1abcd", NameIdFormat = SamlTestIdp.PersistentFormat, Attributes = [],
        });

        AssertFailure(response, AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.NameId);
    }

    [Fact]
    public async Task An_address_outside_the_email_domains_is_refused_with_email_unverified()
    {
        var logs = new CapturingLoggerProvider();
        await using var web = await AppAsync(logs: logs);

        var response = await SignInAsync(web, new SamlResponseOptions { NameId = "ceo@other-company.com" });

        AssertFailure(response, AuthStackErrorCodes.EmailUnverified);
        Assert.Contains(logs.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("other-company.com"));
    }

    [Fact]
    public async Task A_locked_person_is_refused_with_user_locked()
    {
        await using var web = await AppAsync();
        await SeedUserAsync(web, locked: true);

        AssertFailure(await SignInAsync(web), AuthStackErrorCodes.UserLocked);
    }

    [Fact]
    public async Task A_signature_that_cannot_be_read_ends_in_a_redirect_not_an_error()
    {
        await using var web = await AppAsync();
        var request = await LoginAsync(web);
        var document = _idp.Build(new SamlResponseOptions { InResponseTo = request.Id });
        var signatureValue = document.GetElementsByTagName("SignatureValue", "http://www.w3.org/2000/09/xmldsig#")[0]!;
        signatureValue.InnerText = "!!not base64!!";

        var response = await PostAsync(web.Client, SamlTestIdp.Encode(document));

        AssertFailure(response, AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.Signature);
    }

    [Fact]
    public async Task A_callback_without_a_response_is_refused_with_token_invalid()
    {
        await using var web = await AppAsync();

        var response = await web.Client.PostAsync(
            "/authstack/saml/acme/callback", new FormUrlEncodedContent(new Dictionary<string, string>()));

        AssertFailure(response, AuthStackErrorCodes.TokenInvalid);
    }

    // ── Unrequested responses ─────────────────────────────────────────────────

    [Fact]
    public async Task An_unrequested_response_restarts_as_a_sign_in_from_the_app()
    {
        await using var web = await AppAsync();

        var response = await PostAsync(web.Client, _idp.Response(new SamlResponseOptions()));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("http://localhost" + Login, response.Headers.Location!.ToString());
        var marker = CookieHeader(response, "auth_state_csrf_saml_restart=");
        Assert.StartsWith("auth_state_csrf_saml_restart=1;", marker, StringComparison.Ordinal);
        Assert.Contains("samesite=none", marker, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("max-age=120", marker, StringComparison.OrdinalIgnoreCase);
        // Nothing from it signed anyone in.
        Assert.Empty(web.Hooks.SignInCalls);
    }

    [Fact]
    public async Task A_tile_click_ends_signed_in_through_the_restart()
    {
        await using var web = await AppAsync();
        await SeedUserAsync(web);

        var restart = await PostAsync(web.Client, _idp.Response(new SamlResponseOptions()));
        var request = await LoginAsync(web, restart.Headers.Location!.PathAndQuery);
        var callback = await PostAsync(web.Client, _idp.Response(new SamlResponseOptions { InResponseTo = request.Id }));

        var exchange = await (await web.ExchangeAsync(TestWebApp.NonceFrom(callback))).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("ok", exchange.GetProperty("status").GetString());
        Assert.Contains("expires=Thu, 01 Jan 1970", CookieHeader(callback, "auth_state_csrf_saml_restart="), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task An_idp_that_ignores_the_request_fails_with_the_request_reason_rather_than_looping()
    {
        var logs = new CapturingLoggerProvider();
        await using var web = await AppAsync(logs: logs);

        // The IdP answers every restart with another response nobody asked for.
        for (var round = 1; round <= SamlEndpoints.RestartsBeforeLoop; round++)
        {
            var restart = await PostAsync(web.Client, _idp.Response(new SamlResponseOptions()));
            Assert.Equal("http://localhost" + Login, restart.Headers.Location!.ToString());
            Assert.StartsWith($"auth_state_csrf_saml_restart={round};", CookieHeader(restart, "auth_state_csrf_saml_restart="), StringComparison.Ordinal);
            await LoginAsync(web, restart.Headers.Location!.PathAndQuery);
        }
        var again = await PostAsync(web.Client, _idp.Response(new SamlResponseOptions()));

        AssertFailure(again, AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.Request);
        Assert.Contains("expires=Thu, 01 Jan 1970", CookieHeader(again, "auth_state_csrf_saml_restart="), StringComparison.OrdinalIgnoreCase);
        Assert.Contains(logs.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("3 restarted sign-ins in a row without InResponseTo"));
    }

    [Fact]
    public async Task A_tile_click_again_after_a_restart_abandoned_at_the_idp_restarts_again()
    {
        // The restart led to a prompt at the IdP, the person gave up on it and clicked the tile again, or
        // opened the tile twice: no loop, and no setup error that blames the IdP.
        await using var web = await AppAsync();
        await SeedUserAsync(web);

        var first = await PostAsync(web.Client, _idp.Response(new SamlResponseOptions()));
        await LoginAsync(web, first.Headers.Location!.PathAndQuery);
        var second = await PostAsync(web.Client, _idp.Response(new SamlResponseOptions()));
        var request = await LoginAsync(web, second.Headers.Location!.PathAndQuery);

        Assert.Equal("http://localhost" + Login, second.Headers.Location!.ToString());
        Assert.StartsWith("auth_state_csrf_saml_restart=2;", CookieHeader(second, "auth_state_csrf_saml_restart="), StringComparison.Ordinal);
        var callback = await PostAsync(web.Client, _idp.Response(new SamlResponseOptions { InResponseTo = request.Id }));
        Assert.Contains("expires=Thu, 01 Jan 1970", CookieHeader(callback, "auth_state_csrf_saml_restart="), StringComparison.OrdinalIgnoreCase);
        var exchange = await (await web.ExchangeAsync(TestWebApp.NonceFrom(callback))).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("ok", exchange.GetProperty("status").GetString());
    }

    [Fact]
    public async Task A_refused_response_after_a_restart_ends_the_restarts()
    {
        await using var web = await AppAsync();

        var restart = await PostAsync(web.Client, _idp.Response(new SamlResponseOptions()));
        var request = await LoginAsync(web, restart.Headers.Location!.PathAndQuery);
        var callback = await PostAsync(web.Client, _idp.Response(new SamlResponseOptions { InResponseTo = request.Id, Audience = "https://wrong.example.test" }));

        AssertFailure(callback, AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.Audience);
        Assert.Contains("expires=Thu, 01 Jan 1970", CookieHeader(callback, "auth_state_csrf_saml_restart="), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task A_tile_click_after_an_abandoned_sign_in_still_restarts()
    {
        // A CSRF cookie of a sign-in the person gave up on at the IdP is no restart pending.
        await using var web = await AppAsync();
        await LoginAsync(web);

        var response = await PostAsync(web.Client, _idp.Response(new SamlResponseOptions()));

        Assert.Equal("http://localhost" + Login, response.Headers.Location!.ToString());
    }

    // ── The other routes ──────────────────────────────────────────────────────

    [Fact]
    public async Task Oauth_login_forwards_a_saml_provider_to_its_login()
    {
        await using var web = await AppAsync();

        var response = await web.Client.GetAsync("/authstack/oauth/login?provider=acme");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("http://localhost" + Login, response.Headers.Location!.ToString());
    }

    [Fact]
    public async Task Providers_lists_a_saml_entry_with_its_type()
    {
        await using var web = await AppAsync();

        var providers = await web.Client.GetFromJsonAsync<JsonElement>("/authstack/providers");

        Assert.Contains(providers.EnumerateArray(), p =>
            p.GetProperty("id").GetString() == "acme" && p.GetProperty("type").GetString() == "saml");
    }

    [Fact]
    public async Task An_extension_cannot_sign_in_through_a_saml_provider()
    {
        await using var web = await TestWebApp.CreateAsync(
            flows: AuthFlows.Web | AuthFlows.Extension,
            extraConfig: new Dictionary<string, string?>(_idp.Settings())
            {
                ["AuthStack:ExtensionRedirectUris:0"] = "https://ext.chromiumapp.org/",
            });

        var response = await web.Client.GetAsync(
            $"/authstack/oauth/ext-connect?provider=acme&state={new string('a', 43)}&redirect_uri={Uri.EscapeDataString("https://ext.chromiumapp.org/")}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("provider_unknown", (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
    }

    // ── Metadata ──────────────────────────────────────────────────────────────

    [Fact]
    public async Task Metadata_names_the_app_and_a_callback_per_site()
    {
        await using var web = await AppAsync(new()
        {
            ["AuthStack:BackendUrl"] = null,
            ["AuthStack:FrontendUrl"] = null,
            ["AuthStack:Sites:0:BackendUrl"] = "http://localhost",
            ["AuthStack:Sites:1:BackendUrl"] = "http://vault.localhost",
        });

        var response = await web.Client.GetAsync("/authstack/saml/acme/metadata");

        Assert.Equal("application/samlmetadata+xml", response.Content.Headers.ContentType?.MediaType);
        var metadata = new XmlDocument();
        metadata.LoadXml(await response.Content.ReadAsStringAsync());
        var ns = new XmlNamespaceManager(metadata.NameTable);
        ns.AddNamespace("md", "urn:oasis:names:tc:SAML:2.0:metadata");
        Assert.Equal(SamlTestIdp.SpEntityId, metadata.DocumentElement!.GetAttribute("entityID"));
        var sp = (XmlElement)metadata.SelectSingleNode("/md:EntityDescriptor/md:SPSSODescriptor", ns)!;
        Assert.Equal("false", sp.GetAttribute("AuthnRequestsSigned"));
        Assert.Equal("true", sp.GetAttribute("WantAssertionsSigned"));
        Assert.Equal(SamlTestIdp.EmailFormat, sp.SelectSingleNode("md:NameIDFormat", ns)!.InnerText);
        var services = sp.SelectNodes("md:AssertionConsumerService", ns)!.OfType<XmlElement>().ToList();
        Assert.Equal(
            ["http://localhost/authstack/saml/acme/callback", "http://vault.localhost/authstack/saml/acme/callback"],
            services.Select(s => s.GetAttribute("Location")));
        Assert.All(services, s => Assert.Equal("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST", s.GetAttribute("Binding")));
        Assert.Equal(["0", "1"], services.Select(s => s.GetAttribute("index")));
        Assert.Empty(sp.SelectNodes("md:KeyDescriptor", ns)!);
    }

    [Fact]
    public async Task Metadata_lists_the_signing_certificate_when_requests_are_signed()
    {
        using var sp = SamlTestIdp.NewCertificate("CN=Test app");
        await using var web = await AppAsync(new()
        {
            ["AuthStack:Providers:acme:SignRequests"] = "true",
            ["AuthStack:Providers:acme:SpCertificate"] = sp.ExportCertificatePem(),
            ["AuthStack:Providers:acme:SpPrivateKey"] = sp.GetRSAPrivateKey()!.ExportPkcs8PrivateKeyPem(),
        });

        var xml = await web.Client.GetStringAsync("/authstack/saml/acme/metadata");

        Assert.Contains("AuthnRequestsSigned=\"true\"", xml);
        Assert.Contains(Convert.ToBase64String(sp.RawData), xml);
        Assert.DoesNotContain("PRIVATE KEY", xml);
    }

    [Fact]
    public async Task Metadata_of_an_unknown_provider_is_a_404()
    {
        await using var web = await AppAsync();

        var response = await web.Client.GetAsync("/authstack/saml/nobody/metadata");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    // ── IdP metadata from a URL ───────────────────────────────────────────────

    private Dictionary<string, string?> FromMetadataUrl => new()
    {
        ["AuthStack:Providers:acme:IdpEntityId"] = null,
        ["AuthStack:Providers:acme:SsoUrl"] = null,
        ["AuthStack:Providers:acme:IdpCertificate"] = null,
        ["AuthStack:Providers:acme:MetadataUrl"] = "https://idp.example.test/metadata",
    };

    [Fact]
    public async Task A_provider_set_up_from_a_metadata_url_signs_in_and_fetches_it_once()
    {
        var idpServer = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(_idp.MetadataXml()) });
        await using var web = await AppAsync(FromMetadataUrl, services: s =>
            s.AddHttpClient(ProviderHttpClient.NameFor("acme")).ConfigurePrimaryHttpMessageHandler(() => idpServer));
        await SeedUserAsync(web);

        var first = await SignInAsync(web);
        var second = await SignInAsync(web);

        Assert.Contains("#nonce=", first.Headers.Location!.ToString());
        Assert.Contains("#nonce=", second.Headers.Location!.ToString());
        Assert.Equal(1, idpServer.Requests);
    }

    [Fact]
    public async Task Metadata_that_cannot_be_fetched_redirects_with_provider_error()
    {
        var logs = new CapturingLoggerProvider();
        var idpServer = new StubHandler(_ => throw new HttpRequestException("connection refused"));
        await using var web = await AppAsync(FromMetadataUrl, logs, s =>
            s.AddHttpClient(ProviderHttpClient.NameFor("acme")).ConfigurePrimaryHttpMessageHandler(() => idpServer));

        var response = await web.Client.GetAsync(Login);

        AssertFailure(response, AuthStackErrorCodes.ProviderError);
        Assert.Contains(logs.Entries, e => e.Level == LogLevel.Error && e.Message.Contains("https://idp.example.test/metadata"));
    }

    // ── Startup ───────────────────────────────────────────────────────────────

    [Fact]
    public async Task The_app_does_not_start_with_a_saml_entry_that_lacks_its_email_domains()
    {
        var error = await Assert.ThrowsAsync<OptionsValidationException>(() =>
            AppAsync(new() { ["AuthStack:Providers:acme:EmailDomains:0"] = null }));

        Assert.Contains("AuthStack:Providers:acme:EmailDomains must list", error.Message);
    }

    [Fact]
    public async Task An_idp_certificate_close_to_its_expiry_is_warned_of_at_startup()
    {
        using var expiring = SamlTestIdp.NewCertificate("CN=Expiring IdP", DateTimeOffset.UtcNow.AddDays(10));
        var logs = new CapturingLoggerProvider();

        await using var web = await AppAsync(
            new() { ["AuthStack:Providers:acme:IdpCertificate"] = expiring.ExportCertificatePem() }, logs);

        Assert.Contains(logs.Entries, e =>
            e.Level == LogLevel.Warning && e.Message.Contains("IdpCertificate of SAML provider acme expires"));
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler
    {
        private int _requests;

        public int Requests => _requests;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requests);
            return Task.FromResult(answer(request));
        }
    }
}
