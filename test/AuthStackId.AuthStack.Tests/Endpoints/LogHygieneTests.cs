using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>Whatever a person can read in the logs, they can sign in with: the refresh cookie is the
/// session's bearer secret for 30 days, and a nonce, a state token or a magic-link token each stands
/// in for a sign-in in the same way. Each test runs a flow with every log level
/// captured, then looks through all of it for the secrets that flow handled.</summary>
public class LogHygieneTests
{
    /// <summary>AuthStack's own logging, which is what most of these tests are about. ASP.NET Core's
    /// request logging is left out of these: it writes each request's URL, and whether it runs at
    /// all is the host app's logging configuration, which the default app template leaves off.
    /// <see cref="NewLogsOfEverything"/> turns it all the way on.</summary>
    private static CapturingLoggerProvider NewLogs() => new("AuthStackId.AuthStack");

    /// <summary>Every category, ASP.NET Core's request logging among them, as in a host that lets
    /// Microsoft.AspNetCore log at Information or adds HTTP logging. Request logging writes the URL
    /// of each request with its query string, so a secret in a URL the flows use would show up there.</summary>
    private static CapturingLoggerProvider NewLogsOfEverything() => new();

    /// <summary>A test of the host's request logging proves nothing unless that logging ran.</summary>
    private static void AssertRequestsWereLogged(CapturingLoggerProvider logs, string path) =>
        Assert.Contains(logs.Entries, e => e.Message.Contains("Request starting") && e.Message.Contains(path));

    /// <summary>The first 8 hex characters of the value's SHA-256: what the admin area shows for a
    /// session, so a line in the log can be matched to a row on the User page.</summary>
    private static string Fingerprint(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)))[..8].ToLowerInvariant();

    /// <summary>OAuth sign-in as a new user, then register. Returns what the flow handed around:
    /// the state token, the CSRF cookie, the nonce, the refresh cookie, and the secret of the
    /// registration cookie that bound the registration to this browser.</summary>
    private static async Task<List<string>> SignInAsync(TestWebApp web)
    {
        var state = web.CreateTestState("test");
        var csrf = web.GetCsrfCookie(state)!;

        var callback = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);
        var nonce = TestWebApp.NonceFrom(callback);
        var registrationBinding = web.GetRegistrationCookie()!;

        var exchange = await web.ExchangeAsync(nonce);
        exchange.EnsureSuccessStatusCode();
        var body = await exchange.Content.ReadFromJsonAsync<JsonElement>();
        if (body.GetProperty("status").GetString() == "registration_required")
            (await web.Client.PostAsJsonAsync("/authstack/register", new { state = nonce, name = "Test User" }))
                .EnsureSuccessStatusCode();

        Assert.NotNull(web.GetRefreshToken());
        return [state, csrf, nonce, web.GetRefreshToken()!, registrationBinding];
    }

    private static void AssertNoneLogged(CapturingLoggerProvider logs, IEnumerable<string?> secrets)
    {
        foreach (var secret in secrets)
        {
            Assert.False(string.IsNullOrEmpty(secret));
            var leak = logs.FindLeak(secret!);
            Assert.True(leak is null,
                $"A secret reached the log: [{leak?.Level}] {leak?.Category}: {leak?.Text}" +
                $"{Environment.NewLine}{Environment.NewLine}Everything logged:{Environment.NewLine}{logs.Dump()}");
        }
    }

    // ── /refresh ─────────────────────────────────────────────────────────────

    [Fact]
    public async Task Refresh_LogsNoSessionIdOrSignInSecret()
    {
        var logs = NewLogs();
        await using var web = await TestWebApp.CreateAsync(logs: logs);
        var secrets = await SignInAsync(web);

        (await web.Client.PostAsync("/authstack/refresh", null)).EnsureSuccessStatusCode();
        secrets.Add(web.GetRefreshToken()!);

        AssertNoneLogged(logs, secrets);
    }

    [Fact]
    public async Task Refresh_SuccessWritesOnlyDebugLines_AndNamesTheSessionByFingerprint()
    {
        var logs = NewLogs();
        await using var web = await TestWebApp.CreateAsync(logs: logs);
        await SignInAsync(web);
        var token = web.GetRefreshToken()!;
        var before = logs.Entries.Count;

        (await web.Client.PostAsync("/authstack/refresh", null)).EnsureSuccessStatusCode();

        // Information is the default level in production: a refresh happens every few minutes for
        // every signed-in person, and nothing on a normal one is worth a line there.
        var refreshLines = logs.Entries.Skip(before).Where(e => e.Message.StartsWith("[refresh]")).ToList();
        Assert.NotEmpty(refreshLines);
        Assert.All(refreshLines, e => Assert.Equal(LogLevel.Debug, e.Level));
        Assert.Contains(refreshLines, e => e.Text.Contains(Fingerprint(token), StringComparison.Ordinal));
    }

    [Fact]
    public async Task Refresh_ForwardedAfterRotation_LogsNoSessionId()
    {
        var logs = NewLogs();
        await using var web = await TestWebApp.CreateAsync(logs: logs);
        var secrets = await SignInAsync(web);
        var oldToken = web.GetRefreshToken()!;

        (await web.Client.PostAsync("/authstack/refresh", null)).EnsureSuccessStatusCode();
        secrets.Add(web.GetRefreshToken()!);

        // The old cookie, replayed inside the grace window: forwarded to its successor.
        web.SetRefreshToken(oldToken);
        var forwarded = await web.Client.PostAsync("/authstack/refresh", null);
        Assert.Equal(HttpStatusCode.OK, forwarded.StatusCode);
        secrets.Add(web.GetRefreshToken()!);

        AssertNoneLogged(logs, secrets);
    }

    [Fact]
    public async Task Refresh_ReplayOutsideGraceWindow_LogsNoSessionId()
    {
        var logs = NewLogs();
        await using var web = await TestWebApp.CreateAsync(rotationGraceSeconds: 0, logs: logs);
        var secrets = await SignInAsync(web);
        var oldToken = web.GetRefreshToken()!;

        (await web.Client.PostAsync("/authstack/refresh", null)).EnsureSuccessStatusCode();
        secrets.Add(web.GetRefreshToken()!);

        // Theft: the warning for it is the one line here that has to say something, and it must do
        // that without the cookie that triggered it.
        web.SetRefreshToken(oldToken);
        var replay = await web.Client.PostAsync("/authstack/refresh", null);
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
        Assert.Contains(logs.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("session_rotated_replayed"));

        AssertNoneLogged(logs, secrets);
    }

    [Fact]
    public async Task Refresh_UnknownSessionId_LogsNoSessionId()
    {
        var logs = NewLogs();
        await using var web = await TestWebApp.CreateAsync(logs: logs);
        var stranger = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).Replace("+", "-").Replace("/", "_").TrimEnd('=');
        web.SetRefreshToken(stranger);

        var response = await web.Client.PostAsync("/authstack/refresh", null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        AssertNoneLogged(logs, [stranger]);
    }

    // ── /logout ──────────────────────────────────────────────────────────────

    [Fact]
    public async Task Logout_LogsNoSessionId()
    {
        var logs = NewLogs();
        await using var web = await TestWebApp.CreateAsync(logs: logs);
        var secrets = await SignInAsync(web);

        (await web.Client.PostAsync("/authstack/logout", null)).EnsureSuccessStatusCode();

        AssertNoneLogged(logs, secrets);
    }

    // ── The rest of the sign-in paths ────────────────────────────────────────

    [Fact]
    public async Task Callback_RejectedStateToken_LogsNoStateToken()
    {
        var logs = NewLogs();
        await using var web = await TestWebApp.CreateAsync(logs: logs);
        var tampered = web.CreateTestState("test") + "x";

        var response = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(tampered)}",
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains(logs.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("state token rejected"));
        AssertNoneLogged(logs, [tampered]);
    }

    [Fact]
    public async Task MagicLink_SendVerifyAndRefresh_LogsNoTokenOrSessionId()
    {
        var logs = NewLogs();
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true, logs: logs);

        (await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "new@example.com" })).EnsureSuccessStatusCode();
        var token = TestWebApp.TokenFrom(web.EmailSender!.Sent[0].Html);

        (await web.Client.PostAsJsonAsync("/authstack/magic-link/verify", new { token })).EnsureSuccessStatusCode();
        var session = web.GetRefreshToken()!;
        (await web.Client.PostAsync("/authstack/refresh", null)).EnsureSuccessStatusCode();

        AssertNoneLogged(logs, [token, session, web.GetRefreshToken()]);
    }

    // ── What the host's own request logging writes ───────────────────────────

    [Fact]
    public async Task OAuthSignInRegistrationAndRefresh_PutNoSecretInAnyLog_RequestLoggingIncluded()
    {
        var logs = NewLogsOfEverything();
        await using var web = await TestWebApp.CreateAsync(logs: logs);

        var secrets = await SignInAsync(web);
        // The first is the state token. /oauth/callback's URL is the provider's to build, so it carries
        // the state token and the code, and the request that logs the state token spends it (its jti).
        secrets.RemoveAt(0);
        (await web.Client.PostAsync("/authstack/refresh", null)).EnsureSuccessStatusCode();
        secrets.Add(web.GetRefreshToken()!);

        AssertRequestsWereLogged(logs, "/authstack/exchange");
        AssertRequestsWereLogged(logs, "/authstack/register");
        AssertNoneLogged(logs, secrets);
    }

    [Fact]
    public async Task SamlSignInRegistrationAndRefresh_PutNoSecretInAnyLog_RequestLoggingIncluded()
    {
        var logs = NewLogsOfEverything();
        using var idp = SamlTestIdp.Create();
        await using var web = await TestWebApp.CreateAsync(logs: logs, extraConfig: idp.Settings());

        var login = await web.Client.GetAsync("/authstack/saml/acme/login");
        var request = SamlTestIdp.ReadRequest(login.Headers.Location!);
        var csrf = login.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("auth_state_csrf_", StringComparison.Ordinal))
            .Split(';')[0].Split('=', 2)[1];
        // A persistent NameID is an opaque id that would let the person be tracked, and an attribute
        // value is the IdP's to share, not the log's.
        var response = idp.Response(new SamlResponseOptions
        {
            InResponseTo = request.Id,
            NameId = "opaque-persistent-id-5150",
            NameIdFormat = SamlTestIdp.PersistentFormat,
            Attributes = new() { ["mail"] = ["ann@acme.com"], ["department"] = ["attribute-value-8086"] },
        });
        var callback = await web.Client.PostAsync(
            "/authstack/saml/acme/callback",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = response }));
        var nonce = TestWebApp.NonceFrom(callback);
        var registrationBinding = web.GetRegistrationCookie()!;
        (await web.ExchangeAsync(nonce)).EnsureSuccessStatusCode();
        (await web.Client.PostAsJsonAsync("/authstack/register", new { state = nonce, name = "Ann" })).EnsureSuccessStatusCode();
        (await web.Client.PostAsync("/authstack/refresh", null)).EnsureSuccessStatusCode();

        AssertRequestsWereLogged(logs, "/authstack/saml/acme/callback");
        AssertNoneLogged(logs, [csrf, nonce, registrationBinding, web.GetRefreshToken(), "opaque-persistent-id-5150", "attribute-value-8086"]);
    }

    [Fact]
    public async Task MagicLinkSendVerifyAndRefresh_PutNoSecretInAnyLog_RequestLoggingIncluded()
    {
        var logs = NewLogsOfEverything();
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true, logs: logs);

        (await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "new@example.com" })).EnsureSuccessStatusCode();
        var token = TestWebApp.TokenFrom(web.EmailSender!.Sent[0].Html);
        (await web.Client.PostAsJsonAsync("/authstack/magic-link/verify", new { token })).EnsureSuccessStatusCode();
        var session = web.GetRefreshToken()!;
        (await web.Client.PostAsync("/authstack/refresh", null)).EnsureSuccessStatusCode();

        AssertRequestsWereLogged(logs, "/authstack/magic-link/verify");
        AssertNoneLogged(logs, [token, session, web.GetRefreshToken()]);
    }

    [Fact]
    public async Task PasskeyAddSignInAndRefresh_PutNoSecretInAnyLog_RequestLoggingIncluded()
    {
        var logs = NewLogsOfEverything();
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true, includePasskeys: true, logs: logs);
        using var authenticator = new TestAuthenticator();

        await PasskeyEndpointsTests.AddPasskeyAsync(web, authenticator, "a@example.com");
        (await PasskeyEndpointsTests.SignInAsync(web, authenticator)).EnsureSuccessStatusCode();
        var session = web.GetRefreshToken()!;
        (await web.Client.PostAsync("/authstack/refresh", null)).EnsureSuccessStatusCode();

        AssertRequestsWereLogged(logs, "/authstack/passkey/login/complete");
        AssertNoneLogged(logs, [session, web.GetRefreshToken()]);
    }
}
