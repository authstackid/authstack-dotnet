using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Web;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.InMemory;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Saml;

/// <summary>SAML providers added in the admin area: the checks a save makes, each refusing with a message
/// that names the field; sign-in through a provider as soon as it is added, and through its edit at the
/// next sign-in on another app instance; turning one off and deleting it; sign-in by email domain; and the
/// startup check of the settings against the store.</summary>
public sealed class SamlProviderAdminTests : IDisposable
{
    private const string Providers = "/authstack/admin/api/saml/providers";
    private const string Frontend = "http://localhost:5173/auth/callback";

    private readonly SamlTestIdp _idp = SamlTestIdp.Create();

    public void Dispose() => _idp.Dispose();

    /// <summary>An app with the admin area and the app-wide entity ID, and no SAML entry in the settings
    /// unless a test gives one.</summary>
    private static Task<TestWebApp> AppAsync(
        Dictionary<string, string?>? settings = null,
        IAuthStackSamlProviderStore? store = null,
        Action<IServiceCollection>? services = null,
        bool admin = true,
        CapturingLoggerProvider? logs = null)
    {
        var config = new Dictionary<string, string?> { ["AuthStack:Saml:SpEntityId"] = SamlTestIdp.SpEntityId };
        foreach (var (key, value) in settings ?? [])
            config[key] = value;
        return TestWebApp.CreateAsync(
            admin: admin ? a => a.AllowAccess(_ => ValueTask.FromResult(true)) : null,
            extraConfig: config,
            logs: logs,
            services: s =>
            {
                if (store is not null)
                    s.AddSingleton(store);
                services?.Invoke(s);
            });
    }

    private static async Task<HttpClient> AdminAsync(TestWebApp web)
    {
        var client = web.CreateBareClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", await web.IssueAdminTokenAsync());
        return client;
    }

    /// <summary>The form of a provider that trusts the test IdP, set up without a metadata URL.</summary>
    private Form AcmeForm() => new()
    {
        Id = "acme",
        Name = "Acme Corp",
        IdpEntityId = SamlTestIdp.EntityId,
        SsoUrl = SamlTestIdp.SsoUrl,
        IdpCertificate = _idp.CertificatePem,
        EmailDomains = ["acme.com"],
    };

    private static async Task<JsonElement> CreateAsync(TestWebApp web, Form form)
    {
        using var admin = await AdminAsync(web);
        var response = await admin.PostAsJsonAsync(Providers, form);
        Assert.True(response.StatusCode == HttpStatusCode.Created, await response.Content.ReadAsStringAsync());
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private static async Task<JsonElement> PageAsync(TestWebApp web, string id = "acme")
    {
        using var admin = await AdminAsync(web);
        return await admin.GetFromJsonAsync<JsonElement>($"{Providers}/{id}");
    }

    private async Task<HttpResponseMessage> SignInAsync(TestWebApp web, SamlResponseOptions? options = null)
    {
        var login = await web.Client.GetAsync("/authstack/saml/acme/login");
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        Assert.StartsWith(SamlTestIdp.SsoUrl + "?", login.Headers.Location!.ToString());
        var request = SamlTestIdp.ReadRequest(login.Headers.Location!);
        return await web.Client.PostAsync(
            "/authstack/saml/acme/callback",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["SAMLResponse"] = _idp.Response((options ?? new SamlResponseOptions()) with { InResponseTo = request.Id }),
            }));
    }

    private static void AssertSignedIn(HttpResponseMessage response) =>
        Assert.StartsWith(Frontend + "#nonce=", response.Headers.Location?.ToString());

    private static void AssertFailure(HttpResponseMessage response, string code, string? reason = null)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var query = HttpUtility.ParseQueryString(response.Headers.Location!.Query);
        Assert.Equal(code, query["error"]);
        Assert.Equal(reason, query["reason"]);
    }

    private static async Task<HttpResponseMessage> DiscoverAsync(TestWebApp web, string email) =>
        await web.Client.PostAsJsonAsync("/authstack/saml/discover", new { email });

    private Dictionary<string, string?> SettingsEntry(string id, string domain)
    {
        var settings = _idp.Settings(id);
        settings[$"AuthStack:Providers:{id}:EmailDomains:0"] = domain;
        return settings;
    }

    // ── Adding a provider ────────────────────────────────────────────────────

    [Fact]
    public async Task A_provider_added_through_the_admin_api_signs_in_at_once()
    {
        await using var web = await AppAsync();

        var created = await CreateAsync(web, AcmeForm());

        Assert.Equal(1, created.GetProperty("version").GetInt64());
        Assert.Equal("admin@example.com", created.GetProperty("createdBy").GetString());
        var login = await web.Client.GetAsync("/authstack/saml/acme/login");
        var request = SamlTestIdp.ReadRequest(login.Headers.Location!);
        // The app's entity ID, from AuthStack:Saml.
        Assert.Equal(SamlTestIdp.SpEntityId, request.Issuer);
        Assert.Equal(SamlTestIdp.CallbackUrl, request.AssertionConsumerServiceUrl);
        AssertSignedIn(await SignInAsync(web));
    }

    [Fact]
    public async Task An_edit_takes_effect_at_the_next_sign_in_on_another_instance_sharing_the_store()
    {
        var store = new InMemorySamlProviderStore();
        await using var editor = await AppAsync(store: store);
        await using var signIn = await AppAsync(store: store);
        using var rotated = SamlTestIdp.Create();
        await CreateAsync(editor, AcmeForm());
        AssertSignedIn(await SignInAsync(signIn));

        // The IdP moved to a new certificate, and the admin pastes it in on the other instance.
        using var admin = await AdminAsync(editor);
        var update = await admin.PutAsJsonAsync($"{Providers}/acme", AcmeForm() with
        {
            IdpCertificate = rotated.CertificatePem,
            Version = 1,
        });
        Assert.Equal(HttpStatusCode.OK, update.StatusCode);

        AssertFailure(await SignInAsync(signIn), AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.Signature);
        AssertSignedIn(await SignInAsync(signIn, new SamlResponseOptions { SignWith = rotated.Certificate }));
    }

    [Fact]
    public async Task A_provider_set_up_from_its_metadata_url_fetches_it_when_saved_and_once_until_it_is_edited()
    {
        var idpServer = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(_idp.MetadataXml()) });
        await using var web = await AppAsync(services: s =>
            s.AddHttpClient(ProviderHttpClient.StoredSaml).ConfigurePrimaryHttpMessageHandler(() => idpServer));
        var form = AcmeForm() with { IdpEntityId = null, SsoUrl = null, IdpCertificate = null, MetadataUrl = "https://idp.example.test/metadata" };

        await CreateAsync(web, form);
        Assert.Equal(1, idpServer.Requests);

        AssertSignedIn(await SignInAsync(web));
        AssertSignedIn(await SignInAsync(web));
        Assert.Equal(2, idpServer.Requests);

        using var admin = await AdminAsync(web);
        await admin.PutAsJsonAsync($"{Providers}/acme", form with { Name = "Acme Inc", Version = 1 });
        AssertSignedIn(await SignInAsync(web));
        Assert.Equal(4, idpServer.Requests);
    }

    [Fact]
    public async Task The_list_shows_each_provider_with_its_source_domains_state_and_last_attempt()
    {
        await using var web = await AppAsync(SettingsEntry("globex", "globex.com"));
        await CreateAsync(web, AcmeForm() with { EmailDomains = ["Acme.com", "acme.co.uk"] });
        AssertSignedIn(await SignInAsync(web));

        using var admin = await AdminAsync(web);
        var list = await admin.GetFromJsonAsync<JsonElement>(Providers);

        Assert.True(list.GetProperty("canAdd").GetBoolean());
        Assert.Equal(SamlTestIdp.SpEntityId, list.GetProperty("giveToIdp").GetProperty("spEntityId").GetString());
        Assert.Equal(
            "http://localhost/authstack/saml/{id}/callback",
            list.GetProperty("giveToIdp").GetProperty("callbackUrls")[0].GetString());
        var rows = list.GetProperty("providers").EnumerateArray().ToList();
        Assert.Equal(["globex", "acme"], rows.Select(r => r.GetProperty("id").GetString()));
        Assert.Equal("settings", rows[0].GetProperty("source").GetString());
        Assert.Equal("admin", rows[1].GetProperty("source").GetString());
        Assert.Equal("Acme Corp", rows[1].GetProperty("name").GetString());
        Assert.True(rows[1].GetProperty("enabled").GetBoolean());
        // Stored in the form addresses are compared in.
        Assert.Equal(["acme.co.uk", "acme.com"], rows[1].GetProperty("emailDomains").EnumerateArray().Select(d => d.GetString()));
        // A new person, sent to register.
        Assert.Equal("registration", rows[1].GetProperty("lastAttempt").GetProperty("outcome").GetString());
        Assert.Equal(JsonValueKind.Null, rows[0].GetProperty("lastAttempt").ValueKind);
    }

    [Fact]
    public async Task A_providers_page_has_its_form_when_it_was_added_here()
    {
        await using var web = await AppAsync();
        await CreateAsync(web, AcmeForm());

        var page = await PageAsync(web);

        Assert.Equal("admin", page.GetProperty("source").GetString());
        Assert.Equal("Acme Corp", page.GetProperty("name").GetString());
        Assert.Equal(_idp.CertificatePem, page.GetProperty("stored").GetProperty("idpCertificate").GetString());
        Assert.Equal(1, page.GetProperty("stored").GetProperty("version").GetInt64());
        Assert.Equal(SamlTestIdp.EntityId, page.GetProperty("trusted").GetProperty("entityId").GetString());
    }

    [Fact]
    public async Task Every_change_is_logged_naming_the_admin_by_user_id_and_the_provider()
    {
        var logs = new CapturingLoggerProvider();
        await using var web = await AppAsync(logs: logs);
        using var admin = await AdminAsync(web);

        await CreateAsync(web, AcmeForm());
        await admin.PutAsJsonAsync($"{Providers}/acme", AcmeForm() with { Name = "Acme Inc", Version = 1 });
        await admin.PostAsync($"{Providers}/acme/disable", null);
        await admin.PostAsync($"{Providers}/acme/enable", null);
        await admin.DeleteAsync($"{Providers}/acme");

        var lines = logs.Entries
            .Where(e => e.Level == LogLevel.Information && e.Message.StartsWith("SAML provider acme", StringComparison.Ordinal))
            .Select(e => e.Message)
            .ToList();
        Assert.DoesNotContain(logs.Entries, e => e.Message.Contains("admin@example.com"));
        Assert.Equal(
            [
                "SAML provider acme added in the admin area by user admin-1",
                "SAML provider acme changed in the admin area by user admin-1",
                "SAML provider acme turned off in the admin area by user admin-1",
                "SAML provider acme turned on in the admin area by user admin-1",
                "SAML provider acme deleted in the admin area by user admin-1",
            ],
            lines);
    }

    // ── The checks of a save ─────────────────────────────────────────────────

    public static TheoryData<string, Func<Form, Form>, string> Refusals => new()
    {
        { "name", f => f with { Name = " " }, "Name must be set" },
        { "name", f => f with { Name = "Acme\nCorp" }, "Name must be at most 128 characters, with no line breaks" },
        { "id", f => f with { Id = "Acme Corp" }, "Id 'Acme Corp' must be 1 to 64 lower-case letters" },
        { "id", f => f with { Id = "sso" }, "Id 'sso' can't be a SAML provider's" },
        { "id", f => f with { Id = "discover" }, "Id 'discover' can't be a SAML provider's" },
        { "metadataUrl", f => f with { IdpEntityId = null, SsoUrl = null, IdpCertificate = null }, "The provider needs the IdP's metadata: set Metadata URL" },
        { "metadataUrl", f => f with { IdpEntityId = null, SsoUrl = null, IdpCertificate = null, MetadataUrl = "http://idp.example.test/metadata" }, "Metadata URL 'http://idp.example.test/metadata' must be an absolute https URL" },
        { "metadataUrl", f => f with { MetadataUrl = "https://idp.example.test/metadata" }, "The provider sets Metadata URL together with IdP entity ID" },
        { "idpEntityId", f => f with { IdpEntityId = null }, "IdP entity ID must be set" },
        { "ssoUrl", f => f with { SsoUrl = "ftp://idp.example.test/sso" }, "IdP sign-in URL 'ftp://idp.example.test/sso' must be an absolute https URL" },
        { "idpCertificate", f => f with { IdpCertificate = "not a certificate" }, "IdP certificate can't be read as a certificate" },
        { "emailDomains", f => f with { EmailDomains = [] }, "Email domains must list the address domains" },
        { "emailDomains", f => f with { EmailDomains = ["*.acme.com"] }, "Email domains entry '*.acme.com' must be a domain" },
        { "nameIdFormat", f => f with { NameIdFormat = "transient" }, "NameID format is 'transient'" },
        { "signRequests", f => f with { SignRequests = true }, "Sign requests is on, but the app has no signing certificate and key" },
        { "httpTimeoutSeconds", f => f with { HttpTimeoutSeconds = 0 }, "HTTP timeout is 0 seconds" },
        { "metadataRefreshIntervalHours", f => f with { MetadataRefreshIntervalHours = 0 }, "Metadata refresh interval must be greater than zero" },
    };

    [Theory]
    [MemberData(nameof(Refusals))]
    public async Task Every_save_check_refuses_with_a_message_naming_the_field(string field, Func<Form, Form> change, string message)
    {
        await using var web = await AppAsync();
        using var admin = await AdminAsync(web);

        var response = await admin.PostAsJsonAsync(Providers, change(AcmeForm()));

        await AssertRefusedAsync(response, field, message);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"{Providers}/{change(AcmeForm()).Id}")).StatusCode);
    }

    [Fact]
    public async Task A_metadata_url_that_serves_no_metadata_is_refused_when_saved_and_logs_no_error()
    {
        var idpServer = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        var logs = new CapturingLoggerProvider("AuthStackId.AuthStack");
        await using var web = await AppAsync(logs: logs, services: s =>
            s.AddHttpClient(ProviderHttpClient.StoredSaml).ConfigurePrimaryHttpMessageHandler(() => idpServer));
        using var admin = await AdminAsync(web);

        var response = await admin.PostAsJsonAsync(Providers, AcmeForm() with
        {
            IdpEntityId = null, SsoUrl = null, IdpCertificate = null, MetadataUrl = "https://idp.example.test/metadata",
        });

        await AssertRefusedAsync(response, "metadataUrl", "Metadata URL 'https://idp.example.test/metadata' couldn't be read as the IdP's metadata");
        // The refusal tells the admin; their typo is no Error in the app's log.
        Assert.False(logs.Entries.Any(entry => entry.Level >= LogLevel.Error), logs.Dump());
    }

    [Fact]
    public async Task A_domain_another_provider_has_is_refused_whatever_its_source()
    {
        await using var web = await AppAsync(SettingsEntry("globex", "globex.com"));
        using var admin = await AdminAsync(web);
        await CreateAsync(web, AcmeForm() with { Id = "initech", EmailDomains = ["initech.com"] });

        await AssertRefusedAsync(
            await admin.PostAsJsonAsync(Providers, AcmeForm() with { EmailDomains = ["acme.com", "GLOBEX.com"] }),
            "emailDomains", "Email domains lists 'globex.com', which SAML provider 'globex', in the app's settings, has");
        await AssertRefusedAsync(
            await admin.PostAsJsonAsync(Providers, AcmeForm() with { EmailDomains = ["initech.com."] }),
            "emailDomains", "Email domains lists 'initech.com', which SAML provider 'initech', added here, has");
    }

    [Fact]
    public async Task A_provider_keeps_its_own_domains_when_it_is_edited()
    {
        await using var web = await AppAsync();
        await CreateAsync(web, AcmeForm());
        using var admin = await AdminAsync(web);

        var response = await admin.PutAsJsonAsync($"{Providers}/acme", AcmeForm() with { Name = "Acme Inc", Version = 1 });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task An_id_the_settings_use_is_refused()
    {
        await using var web = await AppAsync(SettingsEntry("globex", "globex.com"));
        using var admin = await AdminAsync(web);

        await AssertRefusedAsync(
            await admin.PostAsJsonAsync(Providers, AcmeForm() with { Id = "globex" }),
            "id", "Id 'globex' is the id of a provider in the app's settings (AuthStack:Providers:globex)");
    }

    [Fact]
    public async Task An_id_already_added_is_refused()
    {
        await using var web = await AppAsync();
        await CreateAsync(web, AcmeForm());
        using var admin = await AdminAsync(web);

        var response = await admin.PostAsJsonAsync(Providers, AcmeForm() with { Name = "Another" });

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("id_taken", (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
    }

    [Fact]
    public async Task A_change_made_on_an_older_version_is_refused()
    {
        await using var web = await AppAsync();
        await CreateAsync(web, AcmeForm());
        using var admin = await AdminAsync(web);
        await admin.PutAsJsonAsync($"{Providers}/acme", AcmeForm() with { Name = "First", Version = 1 });

        var response = await admin.PutAsJsonAsync($"{Providers}/acme", AcmeForm() with { Name = "Second", Version = 1 });

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("changed", (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        Assert.Equal("First", (await PageAsync(web)).GetProperty("name").GetString());
    }

    [Fact]
    public async Task Without_the_apps_entity_id_no_provider_can_be_added()
    {
        await using var web = await AppAsync(new() { ["AuthStack:Saml:SpEntityId"] = null });
        using var admin = await AdminAsync(web);

        var list = await admin.GetFromJsonAsync<JsonElement>(Providers);
        var response = await admin.PostAsJsonAsync(Providers, AcmeForm());

        Assert.False(list.GetProperty("canAdd").GetBoolean());
        Assert.Contains("AuthStack:Saml:SpEntityId", list.GetProperty("cannotAddReason").GetString());
        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("cannot_add", (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
    }

    [Fact]
    public async Task A_provider_of_the_settings_is_listed_and_changed_only_there()
    {
        await using var web = await AppAsync(SettingsEntry("acme", "acme.com"));
        using var admin = await AdminAsync(web);

        var page = await PageAsync(web);
        Assert.Equal("settings", page.GetProperty("source").GetString());
        Assert.Equal(JsonValueKind.Null, page.GetProperty("stored").ValueKind);

        foreach (var response in new[]
        {
            await admin.PutAsJsonAsync($"{Providers}/acme", AcmeForm() with { Version = 1 }),
            await admin.PostAsync($"{Providers}/acme/disable", null),
            await admin.DeleteAsync($"{Providers}/acme"),
        })
        {
            Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
            Assert.Equal("from_settings", (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        }
        AssertSignedIn(await SignInAsync(web));
    }

    // ── Off and deleted ──────────────────────────────────────────────────────

    [Fact]
    public async Task A_provider_that_is_off_refuses_sign_in_and_isnt_found_by_its_domain()
    {
        await using var web = await AppAsync();
        await CreateAsync(web, AcmeForm());
        using var admin = await AdminAsync(web);

        Assert.Equal(HttpStatusCode.NoContent, (await admin.PostAsync($"{Providers}/acme/disable", null)).StatusCode);

        AssertFailure(await web.Client.GetAsync("/authstack/saml/acme/login"), AuthStackErrorCodes.ProviderUnknown);
        AssertFailure(
            await web.Client.PostAsync("/authstack/saml/acme/callback", new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["SAMLResponse"] = _idp.Response(new SamlResponseOptions { InResponseTo = "_000abc" }),
            })),
            AuthStackErrorCodes.ProviderUnknown);
        Assert.Equal(HttpStatusCode.NotFound, (await DiscoverAsync(web, "ann@acme.com")).StatusCode);
        var providers = await web.Client.GetFromJsonAsync<JsonElement>("/authstack/providers");
        Assert.DoesNotContain(providers.EnumerateArray(), p => p.GetProperty("type").GetString() is "saml" or "sso");
        // Its IdP's admin may import the SP metadata before it is turned on.
        Assert.Equal(HttpStatusCode.OK, (await web.Client.GetAsync("/authstack/saml/acme/metadata")).StatusCode);
        Assert.False((await PageAsync(web)).GetProperty("enabled").GetBoolean());

        Assert.Equal(HttpStatusCode.NoContent, (await admin.PostAsync($"{Providers}/acme/enable", null)).StatusCode);
        AssertSignedIn(await SignInAsync(web));
    }

    [Fact]
    public async Task A_deleted_provider_is_gone_with_its_record_of_attempts()
    {
        var attempts = new InMemorySamlAttemptStore();
        await using var web = await AppAsync(services: s => s.AddSingleton<IAuthStackSamlAttemptStore>(attempts));
        await CreateAsync(web, AcmeForm());
        AssertSignedIn(await SignInAsync(web));
        Assert.NotEmpty(await attempts.ListAsync("acme"));
        using var admin = await AdminAsync(web);

        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"{Providers}/acme")).StatusCode);

        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"{Providers}/acme")).StatusCode);
        Assert.Empty(await attempts.ListAsync("acme"));
        AssertFailure(await web.Client.GetAsync("/authstack/saml/acme/login"), AuthStackErrorCodes.ProviderUnknown);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.DeleteAsync($"{Providers}/acme")).StatusCode);
    }

    [Fact]
    public async Task A_provider_added_again_under_a_deleted_ones_id_has_its_new_setup()
    {
        using var other = SamlTestIdp.Create();
        await using var web = await AppAsync();
        await CreateAsync(web, AcmeForm());
        AssertSignedIn(await SignInAsync(web));
        using var admin = await AdminAsync(web);
        await admin.DeleteAsync($"{Providers}/acme");

        await CreateAsync(web, AcmeForm() with { IdpCertificate = other.CertificatePem });

        AssertFailure(await SignInAsync(web), AuthStackErrorCodes.ProviderSetupError, ProviderSetupReasons.Signature);
        AssertSignedIn(await SignInAsync(web, new SamlResponseOptions { SignWith = other.Certificate }));
    }

    [Theory]
    [InlineData("acme:version")]
    [InlineData("acme%3Aversion")]
    [InlineData("-acme")]
    public async Task An_id_no_stored_provider_can_have_never_reaches_the_store(string id)
    {
        // A store that fails every read: a lookup that reached it would answer 500, not provider_unknown.
        await using var web = await AppAsync(SettingsEntry("globex", "globex.com"), new UnreadableStore());

        AssertFailure(await web.Client.GetAsync($"/authstack/saml/{id}/login"), AuthStackErrorCodes.ProviderUnknown);
        AssertFailure(await web.Client.GetAsync($"/authstack/oauth/login?provider={id}"), AuthStackErrorCodes.ProviderUnknown);
        Assert.Equal(HttpStatusCode.NotFound, (await web.Client.GetAsync($"/authstack/saml/{id}/metadata")).StatusCode);
    }

    [Fact]
    public async Task An_id_longer_than_a_stored_one_can_be_never_reaches_the_store()
    {
        await using var web = await AppAsync(SettingsEntry("globex", "globex.com"), new UnreadableStore());

        AssertFailure(
            await web.Client.GetAsync($"/authstack/saml/{new string('a', 3000)}/login"), AuthStackErrorCodes.ProviderUnknown);
    }

    [Fact]
    public async Task An_id_in_another_case_finds_the_stored_provider()
    {
        await using var web = await AppAsync();
        await CreateAsync(web, AcmeForm());

        var login = await web.Client.GetAsync("/authstack/saml/ACME/login");

        Assert.StartsWith(SamlTestIdp.SsoUrl + "?", login.Headers.Location!.ToString());
    }

    // ── Sign-in by email domain ──────────────────────────────────────────────

    [Fact]
    public async Task Discover_finds_the_provider_of_the_addresss_domain_whatever_its_source()
    {
        await using var web = await AppAsync(SettingsEntry("globex", "globex.com"));
        await CreateAsync(web, AcmeForm());

        var acme = await DiscoverAsync(web, " Ann@ACME.com ");
        var globex = await DiscoverAsync(web, "bob@globex.com");

        Assert.Equal("acme", (await acme.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("provider").GetString());
        Assert.Equal("globex", (await globex.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("provider").GetString());
    }

    [Fact]
    public async Task Discover_answers_sso_not_found_for_a_domain_no_provider_has()
    {
        await using var web = await AppAsync();
        await CreateAsync(web, AcmeForm());

        // A subdomain is another domain.
        foreach (var email in new[] { "eve@initech.com", "ann@eu.acme.com" })
        {
            var response = await DiscoverAsync(web, email);
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            Assert.Equal(
                AuthStackErrorCodes.SsoNotFound,
                (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        }
    }

    [Theory]
    [InlineData("not an address")]
    [InlineData("Ann <ann@acme.com>")]
    [InlineData("")]
    public async Task Discover_refuses_what_isnt_an_address(string email)
    {
        await using var web = await AppAsync();
        await CreateAsync(web, AcmeForm());

        var response = await DiscoverAsync(web, email);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            AuthStackErrorCodes.InvalidEmail,
            (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
    }

    [Fact]
    public async Task Providers_lists_sso_once_a_saml_provider_is_on()
    {
        await using var web = await AppAsync();
        var before = await web.Client.GetFromJsonAsync<JsonElement>("/authstack/providers");

        await CreateAsync(web, AcmeForm());
        var after = await web.Client.GetFromJsonAsync<JsonElement>("/authstack/providers");

        Assert.DoesNotContain(before.EnumerateArray(), p => p.GetProperty("id").GetString() == "sso");
        Assert.Contains(after.EnumerateArray(), p => p.GetProperty("id").GetString() == "acme" && p.GetProperty("type").GetString() == "saml");
        Assert.Contains(after.EnumerateArray(), p => p.GetProperty("id").GetString() == "sso" && p.GetProperty("type").GetString() == "sso");
    }

    // ── Startup ──────────────────────────────────────────────────────────────

    private static async Task<InMemorySamlProviderStore> StoreWithAsync(string id, string domain)
    {
        var store = new InMemorySamlProviderStore();
        await store.CreateAsync(new StoredSamlProvider
        {
            Id = id,
            Name = "Stored Corp",
            MetadataUrl = "https://idp.example.test/metadata",
            EmailDomains = [domain],
            CreatedBy = "admin@example.com",
            CreatedAt = "2026-12-02T10:00:00.0000000+00:00",
            UpdatedBy = "admin@example.com",
            UpdatedAt = "2026-12-02T10:00:00.0000000+00:00",
        });
        return store;
    }

    [Fact]
    public async Task Startup_stops_when_a_settings_entry_has_a_stored_providers_id()
    {
        var store = await StoreWithAsync("acme", "stored.example");

        var failure = await Assert.ThrowsAsync<OptionsValidationException>(() =>
            AppAsync(SettingsEntry("acme", "acme.com"), store));

        Assert.Contains(
            "AuthStack:Providers:acme has the id of SAML provider 'acme' (Stored Corp), which was added in the admin area",
            failure.Message);
    }

    [Fact]
    public async Task Startup_stops_when_a_settings_entry_lists_a_stored_providers_domain()
    {
        var store = await StoreWithAsync("initech", "acme.com");

        var failure = await Assert.ThrowsAsync<OptionsValidationException>(() =>
            AppAsync(SettingsEntry("acme", "acme.com"), store));

        Assert.Contains(
            "AuthStack:Providers:acme:EmailDomains lists 'acme.com', which SAML provider 'initech' (Stored Corp), added " +
            "in the admin area, also lists",
            failure.Message);
    }

    [Fact]
    public async Task Without_the_admin_area_the_settings_are_the_only_source()
    {
        var store = await StoreWithAsync("acme", "acme.com");
        await using var web = await AppAsync(SettingsEntry("globex", "globex.com"), store, admin: false);

        AssertFailure(await web.Client.GetAsync("/authstack/saml/acme/login"), AuthStackErrorCodes.ProviderUnknown);
        Assert.Equal(HttpStatusCode.NotFound, (await DiscoverAsync(web, "ann@acme.com")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await DiscoverAsync(web, "bob@globex.com")).StatusCode);
    }

    [Fact]
    public async Task A_store_that_cant_be_read_at_startup_is_logged_and_the_app_starts()
    {
        var logs = new CapturingLoggerProvider();

        await using var web = await AppAsync(SettingsEntry("acme", "acme.com"), new UnreadableStore(), logs: logs);

        Assert.Contains(logs.Entries, e =>
            e.Level == LogLevel.Error && e.Message.StartsWith("Could not read the SAML providers added in the admin area"));
        AssertSignedIn(await SignInAsync(web));
    }

    private static async Task AssertRefusedAsync(HttpResponseMessage response, string field, string message)
    {
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{response.StatusCode}: {body}");
        var errors = JsonDocument.Parse(body).RootElement.GetProperty("errors").EnumerateArray().ToList();
        Assert.True(
            errors.Any(e => e.GetProperty("field").GetString() == field
                            && e.GetProperty("message").GetString()!.Contains(message, StringComparison.Ordinal)),
            $"expected a refusal of {field} containing \"{message}\", got: {body}");
    }

    /// <summary>The add and edit forms' body, as the admin page sends it.</summary>
    public sealed record Form
    {
        public string? Id { get; init; }
        public string? Name { get; init; }
        public bool? Enabled { get; init; }
        public string? MetadataUrl { get; init; }
        public string? IdpEntityId { get; init; }
        public string? SsoUrl { get; init; }
        public string? IdpCertificate { get; init; }
        public string[]? EmailDomains { get; init; }
        public string? NameIdFormat { get; init; }
        public bool? SignRequests { get; init; }
        public bool? ForceAuthn { get; init; }
        public double? MetadataRefreshIntervalHours { get; init; }
        public int? HttpTimeoutSeconds { get; init; }
        public long? Version { get; init; }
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

    private sealed class UnreadableStore : IAuthStackSamlProviderStore
    {
        public Task<StoredSamlProvider?> GetAsync(string id, CancellationToken ct = default) => throw Down();
        public Task<IReadOnlyList<StoredSamlProvider>> ListAsync(CancellationToken ct = default) => throw Down();
        public Task<StoredSamlProvider?> CreateAsync(StoredSamlProvider provider, CancellationToken ct = default) => throw Down();
        public Task<StoredSamlProvider?> UpdateAsync(StoredSamlProvider changed, CancellationToken ct = default) => throw Down();
        public Task<bool> DeleteAsync(string id, CancellationToken ct = default) => throw Down();

        private static InvalidOperationException Down() => new("The store is down.");
    }
}
