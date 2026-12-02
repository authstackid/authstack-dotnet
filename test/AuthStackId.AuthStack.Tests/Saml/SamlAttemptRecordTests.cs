using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography.Xml;
using System.Text.Json;
using System.Web;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.InMemory;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Saml;

/// <summary>The record of SAML attempts, from entries the callback wrote: each rule's line, as the admin
/// area's SAML page shows it, the reference on a setup error, and what the record never keeps.</summary>
public sealed class SamlAttemptRecordTests : IDisposable
{
    private const string Login = "/authstack/saml/acme/login";
    private const string Page = "/authstack/admin/api/saml/providers/acme";

    private readonly SamlTestIdp _idp = SamlTestIdp.Create();
    private readonly TestTimeProvider _clock = new();

    public void Dispose() => _idp.Dispose();

    private async Task<TestWebApp> AppAsync(
        Dictionary<string, string?>? settings = null, Action<IServiceCollection>? services = null, bool admin = true)
    {
        var config = _idp.Settings();
        foreach (var (key, value) in settings ?? [])
            config[key] = value;
        var web = await TestWebApp.CreateAsync(
            admin: admin ? a => a.AllowAccess(_ => ValueTask.FromResult(true)) : null,
            extraConfig: config,
            services: s =>
            {
                s.AddSingleton<TimeProvider>(_clock);
                // The state store on the same clock, so a request can outlive its 10 minutes.
                s.AddSingleton<IAuthStackStateStore>(new InMemoryStateStore(_clock));
                services?.Invoke(s);
            });
        return web;
    }

    private static async Task<SentRequest> LoginAsync(TestWebApp web)
    {
        var response = await web.Client.GetAsync(Login);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        return SamlTestIdp.ReadRequest(response.Headers.Location!);
    }

    private static Task<HttpResponseMessage> PostAsync(HttpClient client, string encoded) =>
        client.PostAsync(
            "/authstack/saml/acme/callback",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = encoded }));

    private SamlResponseOptions Answer(SentRequest request) =>
        new() { InResponseTo = request.Id, Now = _clock.GetUtcNow() };

    private async Task<HttpResponseMessage> SignInAsync(TestWebApp web, Func<SamlResponseOptions, SamlResponseOptions>? change = null)
    {
        // A second apart, so the page's newest-first order is the order of the sign-ins.
        _clock.Advance(TimeSpan.FromSeconds(1));
        var request = await LoginAsync(web);
        var options = Answer(request);
        return await PostAsync(web.Client, _idp.Response(change is null ? options : change(options)));
    }

    private static async Task<JsonElement> PageAsync(TestWebApp web)
    {
        using var admin = web.CreateBareClient();
        admin.DefaultRequestHeaders.Authorization = new("Bearer", await web.IssueAdminTokenAsync());
        return await admin.GetFromJsonAsync<JsonElement>(Page);
    }

    private static async Task<JsonElement> NewestAsync(TestWebApp web) =>
        (await PageAsync(web)).GetProperty("attempts")[0];

    private static async Task SeedUserAsync(TestWebApp web, bool locked = false)
    {
        using var scope = web.GetServiceScope();
        var now = DateTimeOffset.UtcNow.ToString("O");
        await scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>().CreateAsync(new AuthStackUser
        {
            UserId = "user-ann", Email = "ann@acme.com", Name = "Ann", CreatedAt = now, LastLoginAt = now,
            LockedAt = locked ? now : null,
        });
    }

    private static void AssertLine(JsonElement attempt, string rule, string side)
    {
        var line = attempt.GetProperty("line");
        Assert.Equal(rule, line.GetProperty("rule").GetString());
        Assert.Equal(side, line.GetProperty("side").GetString());
    }

    private static string? Query(HttpResponseMessage response, string name) =>
        HttpUtility.ParseQueryString(response.Headers.Location!.Query)[name];

    // ── The record ────────────────────────────────────────────────────────────

    [Fact]
    public async Task A_request_id_carries_its_slot_in_the_ring()
    {
        await using var web = await AppAsync();

        var first = await LoginAsync(web);
        var second = await LoginAsync(web);

        Assert.StartsWith("_000", first.Id);
        Assert.StartsWith("_001", second.Id);
    }

    [Fact]
    public async Task A_sign_in_is_recorded_on_its_start_with_the_account_it_reached()
    {
        await using var web = await AppAsync();
        await SeedUserAsync(web);

        await SignInAsync(web);

        var page = await PageAsync(web);
        var attempt = Assert.Single(page.GetProperty("attempts").EnumerateArray());
        Assert.Equal("signed_in", attempt.GetProperty("outcome").GetString());
        Assert.NotEqual(JsonValueKind.Null, attempt.GetProperty("startedAt").ValueKind);
        Assert.Equal("user-ann", attempt.GetProperty("facts").GetProperty("userId").GetString());
        Assert.Equal(JsonValueKind.Null, attempt.GetProperty("line").ValueKind);
    }

    [Fact]
    public async Task A_new_person_is_recorded_as_sent_to_registration()
    {
        await using var web = await AppAsync();

        await SignInAsync(web);

        Assert.Equal("registration", (await NewestAsync(web)).GetProperty("outcome").GetString());
    }

    [Fact]
    public async Task A_request_without_an_answer_yet_is_pending_with_no_line()
    {
        await using var web = await AppAsync();

        await LoginAsync(web);

        var attempt = await NewestAsync(web);
        Assert.Equal("pending", attempt.GetProperty("outcome").GetString());
        Assert.Equal(JsonValueKind.Null, attempt.GetProperty("line").ValueKind);
    }

    [Fact]
    public async Task Nothing_is_recorded_without_the_admin_area()
    {
        var store = new InMemorySamlAttemptStore();
        await using var web = await AppAsync(admin: false, services: s => s.AddSingleton<IAuthStackSamlAttemptStore>(store));

        await LoginAsync(web);
        var failed = await SignInAsync(web, o => o with { Audience = "https://other.example.test" });

        Assert.Empty(await store.ListAsync("acme"));
        Assert.Null(Query(failed, "ref"));
        Assert.Equal(ProviderSetupReasons.Audience, Query(failed, "reason"));
    }

    [Fact]
    public async Task The_page_shows_the_values_to_give_the_idp_and_what_the_app_trusts()
    {
        await using var web = await AppAsync();

        var page = await PageAsync(web);

        var give = page.GetProperty("giveToIdp");
        Assert.Equal(SamlTestIdp.SpEntityId, give.GetProperty("spEntityId").GetString());
        Assert.Equal([SamlTestIdp.CallbackUrl], give.GetProperty("callbackUrls").EnumerateArray().Select(u => u.GetString()));
        Assert.Equal(
            ["http://localhost/authstack/saml/acme/metadata"],
            give.GetProperty("metadataUrls").EnumerateArray().Select(u => u.GetString()));
        var trusted = page.GetProperty("trusted");
        Assert.Equal(SamlTestIdp.EntityId, trusted.GetProperty("entityId").GetString());
        Assert.Equal(_idp.Certificate.Thumbprint, trusted.GetProperty("certificates")[0].GetProperty("thumbprint").GetString());
        Assert.True(page.GetProperty("recording").GetBoolean());
    }

    [Fact]
    public async Task The_page_counts_each_outcome()
    {
        await using var web = await AppAsync();

        await SignInAsync(web);
        await SignInAsync(web);
        await SignInAsync(web, o => o with { Audience = "https://other.example.test" });

        var counts = (await PageAsync(web)).GetProperty("counts").EnumerateArray()
            .Select(c => (c.GetProperty("outcome").GetString(), c.GetProperty("reason").GetString(), c.GetProperty("count").GetInt32()))
            .ToList();
        Assert.Equal([("registration", null, 2), ("provider_setup_error", "audience", 1)], counts);
    }

    [Fact]
    public async Task The_page_of_an_unknown_provider_is_not_found()
    {
        await using var web = await AppAsync();
        using var admin = web.CreateBareClient();
        admin.DefaultRequestHeaders.Authorization = new("Bearer", await web.IssueAdminTokenAsync());

        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync("/authstack/admin/api/saml/providers/nobody")).StatusCode);
    }

    // ── The reference ─────────────────────────────────────────────────────────

    [Fact]
    public async Task A_setup_error_carries_the_reference_that_finds_its_attempt()
    {
        await using var web = await AppAsync();
        var request = await LoginAsync(web);

        var failed = await PostAsync(web.Client, _idp.Response(Answer(request) with { Audience = "https://other.example.test" }));

        var reference = Query(failed, "ref");
        Assert.Equal(request.Id.Substring(1, 8), reference);
        using var admin = web.CreateBareClient();
        admin.DefaultRequestHeaders.Authorization = new("Bearer", await web.IssueAdminTokenAsync());
        var attempt = await admin.GetFromJsonAsync<JsonElement>($"{Page}/attempts/{reference}");
        Assert.Equal(reference, attempt.GetProperty("reference").GetString());
        AssertLine(attempt, "audience", "both");
    }

    [Fact]
    public async Task An_unknown_reference_is_not_found()
    {
        await using var web = await AppAsync();
        using var admin = web.CreateBareClient();
        admin.DefaultRequestHeaders.Authorization = new("Bearer", await web.IssueAdminTokenAsync());

        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"{Page}/attempts/000abcde")).StatusCode);
    }

    [Fact]
    public async Task Only_a_setup_error_carries_a_reference()
    {
        await using var web = await AppAsync();
        var request = await LoginAsync(web);

        // No cookie: someone else's browser.
        var failed = await PostAsync(web.CreateBareClient(), _idp.Response(Answer(request)));

        Assert.Equal(AuthStackErrorCodes.CsrfMissing, Query(failed, "error"));
        Assert.Null(Query(failed, "ref"));
    }

    [Fact]
    public async Task A_setup_error_carries_no_reference_when_the_store_keeps_no_attempts()
    {
        // An app's own store set without an attempt store falls back to the no-op one.
        await using var web = await AppAsync(
            services: s => s.AddSingleton<IAuthStackSamlAttemptStore, NoOpSamlAttemptStore>());
        var request = await LoginAsync(web);

        var failed = await PostAsync(web.Client, _idp.Response(Answer(request) with { Audience = "https://other.example.test" }));

        Assert.Equal(AuthStackErrorCodes.ProviderSetupError, Query(failed, "error"));
        Assert.Null(Query(failed, "ref"));
        Assert.False((await PageAsync(web)).GetProperty("recording").GetBoolean());
    }

    // ── What is never kept ────────────────────────────────────────────────────

    [Fact]
    public async Task No_entry_holds_the_assertion_an_attribute_value_or_an_opaque_name_id()
    {
        var store = new InMemorySamlAttemptStore();
        await using var web = await AppAsync(services: s => s.AddSingleton<IAuthStackSamlAttemptStore>(store));
        var secrets = new SamlResponseOptions
        {
            NameId = "opaque-person-id-4711",
            NameIdFormat = SamlTestIdp.PersistentFormat,
            Attributes = new()
            {
                ["mail"] = ["grace.secret@acme.com"],
                ["displayName"] = ["Grace Hidden"],
                ["department"] = ["Payroll Ninjas"],
            },
        };

        // Signed in, and refused at two checks, which read every fact before the check that failed.
        var signedIn = await SignInAsync(web, o => secrets with { InResponseTo = o.InResponseTo, Now = o.Now });
        await SignInAsync(web, o => secrets with { InResponseTo = o.InResponseTo, Now = o.Now, Audience = "https://other.example.test" });
        await SignInAsync(web, o => secrets with { InResponseTo = o.InResponseTo, Now = o.Now, Issuer = "https://evil.example.test" });

        var stored = JsonSerializer.Serialize(await store.ListAsync("acme"));
        Assert.Equal(3, (await store.ListAsync("acme")).Count(a => a.Answer is not null));
        // The names of the attributes are kept, and the address's domain.
        Assert.Contains("department", stored);
        Assert.Contains("\"acme.com\"", stored);
        foreach (var value in new[] { "opaque-person-id-4711", "grace.secret", "Grace Hidden", "Payroll Ninjas", "<saml", "SAMLResponse" })
            Assert.DoesNotContain(value, stored);
        Assert.DoesNotContain(TestWebApp.NonceFrom(signedIn), stored);
    }

    // ── The rules, from entries the callback wrote ────────────────────────────

    [Fact]
    public async Task Requests_that_never_come_back_are_unanswered_on_the_idp_side()
    {
        await using var web = await AppAsync();
        await LoginAsync(web);
        await LoginAsync(web);

        _clock.Advance(TimeSpan.FromMinutes(11));

        var attempts = (await PageAsync(web)).GetProperty("attempts").EnumerateArray().ToList();
        Assert.Equal(2, attempts.Count);
        foreach (var attempt in attempts)
        {
            Assert.Equal("unanswered", attempt.GetProperty("outcome").GetString());
            AssertLine(attempt, "no_answers", "idp");
            Assert.Contains(SamlTestIdp.SpEntityId, attempt.GetProperty("line").GetProperty("text").GetString());
            Assert.Contains(SamlTestIdp.CallbackUrl, attempt.GetProperty("line").GetProperty("text").GetString());
        }
    }

    [Fact]
    public async Task A_request_that_doesnt_come_back_while_others_do_points_at_the_person()
    {
        await using var web = await AppAsync();
        await SignInAsync(web);
        await LoginAsync(web);

        _clock.Advance(TimeSpan.FromMinutes(11));

        var unanswered = (await PageAsync(web)).GetProperty("attempts").EnumerateArray()
            .Single(a => a.GetProperty("outcome").GetString() == "unanswered");
        AssertLine(unanswered, "some_unanswered", "idp");
    }

    [Fact]
    public async Task A_wrong_audience_points_at_both_sides()
    {
        await using var web = await AppAsync();

        await SignInAsync(web, o => o with { Audience = "https://other.example.test" });

        var attempt = await NewestAsync(web);
        AssertLine(attempt, "audience", "both");
        Assert.NotEqual(JsonValueKind.Null, attempt.GetProperty("startedAt").ValueKind);
        Assert.Contains("https://other.example.test", attempt.GetProperty("line").GetProperty("text").GetString());
    }

    [Fact]
    public async Task A_wrong_destination_points_at_the_apps_own_address()
    {
        await using var web = await AppAsync();

        await SignInAsync(web, o => o with { Destination = "https://app.example.test/authstack/saml/acme/callback" });

        AssertLine(await NewestAsync(web), "recipient", "sp");
    }

    [Fact]
    public async Task A_wrong_recipient_beside_the_right_destination_points_at_the_idps_recipient_setting()
    {
        await using var web = await AppAsync();

        await SignInAsync(web, o => o with { Recipient = "https://app.example.test/elsewhere" });

        var attempt = await NewestAsync(web);
        AssertLine(attempt, "recipient_idp", "idp");
        Assert.Contains("https://app.example.test/elsewhere", attempt.GetProperty("line").GetProperty("text").GetString());
    }

    [Fact]
    public async Task A_wrong_recipient_with_no_destination_points_at_the_apps_own_address()
    {
        await using var web = await AppAsync();

        await SignInAsync(web, o => o with { Destination = null, Recipient = "https://app.example.test/authstack/saml/acme/callback" });

        AssertLine(await NewestAsync(web), "recipient", "sp");
    }

    [Fact]
    public async Task Another_issuer_points_at_the_apps_settings()
    {
        await using var web = await AppAsync();

        await SignInAsync(web, o => o with { Issuer = "https://other-idp.example.test", ResponseIssuer = null });

        AssertLine(await NewestAsync(web), "issuer", "sp");
    }

    [Fact]
    public async Task A_newer_signing_certificate_is_a_rotation_fixed_on_the_app()
    {
        using var newer = SamlTestIdp.NewCertificate("CN=Rotated IdP", notBefore: DateTimeOffset.UtcNow.AddHours(-1));
        await using var web = await AppAsync();

        await SignInAsync(web, o => o with { SignWith = newer });

        var attempt = await NewestAsync(web);
        AssertLine(attempt, "certificate_rotated", "sp");
        Assert.Contains(newer.Thumbprint, attempt.GetProperty("line").GetProperty("text").GetString());
    }

    [Fact]
    public async Task An_older_unknown_certificate_belongs_to_another_idp_app()
    {
        using var older = SamlTestIdp.NewCertificate("CN=Other IdP app", notBefore: DateTimeOffset.UtcNow.AddDays(-30));
        await using var web = await AppAsync();

        await SignInAsync(web, o => o with { SignWith = older });

        AssertLine(await NewestAsync(web), "certificate_unknown", "sp");
    }

    [Fact]
    public async Task A_trusted_certificate_whose_signature_fails_points_at_the_idps_algorithm()
    {
        await using var web = await AppAsync();

        await SignInAsync(web, o => o with { SignatureMethod = SignedXml.XmlDsigRSASHA1Url });

        AssertLine(await NewestAsync(web), "signature_invalid", "idp");
    }

    [Fact]
    public async Task Nothing_signed_points_at_the_idp()
    {
        await using var web = await AppAsync();

        await SignInAsync(web, o => o with { SignAssertion = false });

        var attempt = await NewestAsync(web);
        AssertLine(attempt, "unsigned", "idp");
        Assert.Equal("neither", attempt.GetProperty("facts").GetProperty("signed").GetString());
    }

    [Fact]
    public async Task An_assertion_outside_the_clock_tolerance_points_at_a_clock_with_the_difference()
    {
        await using var web = await AppAsync();

        await SignInAsync(web, o => o with
        {
            NotOnOrAfter = _clock.GetUtcNow().AddMinutes(-10),
            ConfirmationNotOnOrAfter = _clock.GetUtcNow().AddMinutes(-10),
        });

        var attempt = await NewestAsync(web);
        AssertLine(attempt, "clock", "deployment");
        Assert.Contains("expired 600 seconds", attempt.GetProperty("line").GetProperty("text").GetString());
    }

    [Fact]
    public async Task A_transient_name_id_points_at_both_sides()
    {
        await using var web = await AppAsync();

        await SignInAsync(web, o => o with { NameIdFormat = SamlTestIdp.TransientFormat, NameId = "_t123" });

        AssertLine(await NewestAsync(web), "name_id", "both");
    }

    [Fact]
    public async Task A_refused_name_id_format_points_at_both_sides()
    {
        await using var web = await AppAsync();

        await SignInAsync(web, o => o with
        {
            Status = "urn:oasis:names:tc:SAML:2.0:status:Requester",
            SubStatus = "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy",
        });

        var attempt = await NewestAsync(web);
        AssertLine(attempt, "name_id", "both");
        Assert.Contains("refused the NameID format", attempt.GetProperty("line").GetProperty("text").GetString());
    }

    [Fact]
    public async Task An_address_outside_the_domains_for_everyone_points_at_the_apps_email_domains()
    {
        await using var web = await AppAsync();

        await SignInAsync(web, o => o with { NameId = "ann@acme.co.uk" });

        var attempt = await NewestAsync(web);
        AssertLine(attempt, "domain_everyone", "sp");
        Assert.Equal("acme.co.uk", attempt.GetProperty("facts").GetProperty("emailDomain").GetString());
    }

    [Fact]
    public async Task An_address_outside_the_domains_for_one_person_points_at_neither_side()
    {
        await using var web = await AppAsync();
        await SignInAsync(web);

        await SignInAsync(web, o => o with { NameId = "guest@gmail.com" });

        AssertLine(await NewestAsync(web), "domain_one_person", "neither");
    }

    [Fact]
    public async Task A_request_lost_within_its_10_minutes_points_at_the_deployment()
    {
        await using var web = await AppAsync();
        var request = await LoginAsync(web);
        // Another app instance with a store of its own: this one never saw the request.
        using (var scope = web.GetServiceScope())
            await scope.ServiceProvider.GetRequiredService<IAuthStackStateStore>().TakeSamlRequestAsync(request.Id);

        await PostAsync(web.Client, _idp.Response(Answer(request)));

        var attempt = await NewestAsync(web);
        Assert.Equal("state_replayed", attempt.GetProperty("outcome").GetString());
        AssertLine(attempt, "request_lost", "deployment");
    }

    [Fact]
    public async Task An_answer_to_a_request_the_record_doesnt_hold_points_at_the_deployment()
    {
        await using var web = await AppAsync();

        await PostAsync(web.Client, _idp.Response(new SamlResponseOptions { InResponseTo = "_123" + new string('x', 43), Now = _clock.GetUtcNow() }));

        var attempt = await NewestAsync(web);
        Assert.Equal(JsonValueKind.Null, attempt.GetProperty("startedAt").ValueKind);
        AssertLine(attempt, "request_lost", "deployment");
    }

    [Fact]
    public async Task A_request_answered_after_its_10_minutes_points_at_neither_side()
    {
        await using var web = await AppAsync();
        var request = await LoginAsync(web);
        _clock.Advance(TimeSpan.FromMinutes(11));

        await PostAsync(web.Client, _idp.Response(Answer(request)));

        var attempt = await NewestAsync(web);
        Assert.Equal("state_replayed", attempt.GetProperty("outcome").GetString());
        AssertLine(attempt, "request_late", "neither");
    }

    [Fact]
    public async Task An_answer_posted_twice_points_at_neither_side()
    {
        await using var web = await AppAsync();
        var request = await LoginAsync(web);
        var response = _idp.Response(Answer(request));

        await PostAsync(web.Client, response);
        await PostAsync(web.Client, response);

        var attempts = (await PageAsync(web)).GetProperty("attempts").EnumerateArray().ToList();
        Assert.Equal(2, attempts.Count);
        var second = attempts.Single(a => a.GetProperty("outcome").GetString() == "state_replayed");
        AssertLine(second, "answered_twice", "neither");
    }

    [Fact]
    public async Task A_missing_csrf_cookie_points_at_the_apps_address()
    {
        await using var web = await AppAsync();
        var request = await LoginAsync(web);

        await PostAsync(web.CreateBareClient(), _idp.Response(Answer(request)));

        AssertLine(await NewestAsync(web), "csrf_missing", "sp");
    }

    [Fact]
    public async Task A_changed_csrf_cookie_points_at_neither_side()
    {
        await using var web = await AppAsync();
        var request = await LoginAsync(web);
        using var client = web.CreateBareClient();
        client.DefaultRequestHeaders.Add("Cookie", $"{AuthCookies.CsrfCookieName(new AuthStackOptions(), request.Id)}=forged");

        await PostAsync(client, _idp.Response(Answer(request)));

        AssertLine(await NewestAsync(web), "csrf_invalid", "neither");
    }

    [Fact]
    public async Task A_locked_account_points_at_neither_side()
    {
        await using var web = await AppAsync();
        await SeedUserAsync(web, locked: true);

        await SignInAsync(web);

        AssertLine(await NewestAsync(web), "user_locked", "neither");
    }

    [Fact]
    public async Task An_idp_that_ignores_requests_points_at_the_idp_and_each_restart_is_recorded()
    {
        await using var web = await AppAsync();
        var unrequested = _idp.Response(new SamlResponseOptions { Now = _clock.GetUtcNow() });

        for (var i = 0; i < SamlEndpoints.RestartsBeforeLoop + 1; i++)
            await PostAsync(web.Client, unrequested);

        var attempts = (await PageAsync(web)).GetProperty("attempts").EnumerateArray().ToList();
        Assert.Equal(SamlEndpoints.RestartsBeforeLoop, attempts.Count(a => a.GetProperty("outcome").GetString() == "restarted"));
        var failed = attempts.Single(a => a.GetProperty("outcome").GetString() == "provider_setup_error");
        AssertLine(failed, "idp_initiated_only", "idp");
    }

    [Fact]
    public async Task Any_other_idp_status_points_at_the_idp_with_its_message()
    {
        await using var web = await AppAsync();

        await SignInAsync(web, o => o with
        {
            Status = "urn:oasis:names:tc:SAML:2.0:status:Responder",
            SubStatus = "urn:oasis:names:tc:SAML:2.0:status:RequestDenied",
            StatusMessage = "User is not assigned to this application",
        });

        var attempt = await NewestAsync(web);
        AssertLine(attempt, "idp_status", "idp");
        Assert.Contains("User is not assigned to this application", attempt.GetProperty("line").GetProperty("text").GetString());
    }

    [Fact]
    public async Task An_encrypted_assertion_points_at_the_idp()
    {
        await using var web = await AppAsync();
        var request = await LoginAsync(web);
        var document = _idp.Build(Answer(request));
        var root = document.DocumentElement!;
        root.RemoveChild(root["Assertion", SamlTestIdp.AssertionNs]!);
        root.AppendChild(document.CreateElement("saml", "EncryptedAssertion", SamlTestIdp.AssertionNs));

        await PostAsync(web.Client, SamlTestIdp.Encode(document));

        AssertLine(await NewestAsync(web), "encrypted", "idp");
    }

    [Fact]
    public async Task An_unreadable_post_points_at_neither_side()
    {
        await using var web = await AppAsync();

        await PostAsync(web.Client, SamlTestIdp.Encode("<not-saml/>"));

        AssertLine(await NewestAsync(web), "unreadable", "neither");
    }

    [Fact]
    public async Task Metadata_that_cannot_be_fetched_points_at_the_apps_metadata_url()
    {
        await using var web = await AppAsync(
            new()
            {
                ["AuthStack:Providers:acme:IdpEntityId"] = null,
                ["AuthStack:Providers:acme:SsoUrl"] = null,
                ["AuthStack:Providers:acme:IdpCertificate"] = null,
                ["AuthStack:Providers:acme:MetadataUrl"] = "https://idp.example.test/metadata",
            },
            s => s.AddHttpClient(ProviderHttpClient.NameFor("acme"))
                .ConfigurePrimaryHttpMessageHandler(() => new FailingHandler()));

        await web.Client.GetAsync(Login);

        var page = await PageAsync(web);
        AssertLine(page.GetProperty("attempts")[0], "metadata_unavailable", "sp");
        Assert.Contains("https://idp.example.test/metadata", page.GetProperty("trusted").GetProperty("error").GetString());
    }

    private sealed class FailingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new HttpRequestException("connection refused");
    }
}
