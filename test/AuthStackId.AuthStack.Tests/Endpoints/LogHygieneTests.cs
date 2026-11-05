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
/// session's bearer secret for 30 days, and a nonce, a state token, a magic-link token or an email
/// code each stands in for a sign-in in the same way. Each test runs a flow with every log level
/// captured, then looks through all of it for the secrets that flow handled.</summary>
public class LogHygieneTests
{
    /// <summary>What these tests are about is AuthStack's own logging. ASP.NET Core's request logging
    /// is left out: it writes each request's URL with its query string, so a nonce, a state token or
    /// a magic-link token that travels in a URL shows up there whenever the host app lets
    /// Microsoft.AspNetCore log at Information. The default app template does not.</summary>
    private static CapturingLoggerProvider NewLogs() => new("AuthStackId.AuthStack");

    /// <summary>The first 8 hex characters of the value's SHA-256: what the admin area shows for a
    /// session, so a line in the log can be matched to a row on the User page.</summary>
    private static string Fingerprint(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)))[..8].ToLowerInvariant();

    /// <summary>OAuth sign-in as a new user, then register. Returns what the flow handed around:
    /// the state token, the CSRF cookie, and the nonce. The refresh cookie ends up in the jar.</summary>
    private static async Task<List<string>> SignInAsync(TestWebApp web)
    {
        var state = web.CreateTestState("test");
        var csrf = web.GetCsrfCookie()!;

        var callback = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}",
            HttpCompletionOption.ResponseHeadersRead);
        var nonce = Uri.UnescapeDataString(Regex.Match(callback.Headers.Location!.ToString(), "nonce=([^&]+)").Groups[1].Value);

        var exchange = await web.Client.GetAsync($"/authstack/exchange?state={Uri.EscapeDataString(nonce)}");
        exchange.EnsureSuccessStatusCode();
        var body = await exchange.Content.ReadFromJsonAsync<JsonElement>();
        if (body.GetProperty("status").GetString() == "registration_required")
            (await web.Client.PostAsJsonAsync("/authstack/register", new { state = nonce, name = "Test User" }))
                .EnsureSuccessStatusCode();

        Assert.NotNull(web.GetRefreshToken());
        return [state, csrf, nonce, web.GetRefreshToken()!];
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
    public async Task MagicLink_SendVerifyExchangeAndRefresh_LogsNoTokenNonceOrSessionId()
    {
        var logs = NewLogs();
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true, logs: logs);

        (await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "new@example.com" })).EnsureSuccessStatusCode();
        var token = Uri.UnescapeDataString(Regex.Match(web.EmailSender!.Sent[0].Html, "token=([^&\"]+)").Groups[1].Value);

        var verify = await web.Client.GetAsync(
            $"/authstack/magic-link/verify?token={Uri.EscapeDataString(token)}", HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal(HttpStatusCode.Redirect, verify.StatusCode);
        var nonce = Uri.UnescapeDataString(Regex.Match(verify.Headers.Location!.ToString(), "nonce=([^&]+)").Groups[1].Value);

        (await web.Client.GetAsync($"/authstack/exchange?state={Uri.EscapeDataString(nonce)}")).EnsureSuccessStatusCode();
        var session = web.GetRefreshToken()!;
        (await web.Client.PostAsync("/authstack/refresh", null)).EnsureSuccessStatusCode();

        AssertNoneLogged(logs, [token, nonce, session, web.GetRefreshToken()]);
    }

    [Fact]
    public async Task Passkey_EmailCodeRegistration_LogsNoCodeOrSessionId()
    {
        var logs = NewLogs();
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true, includePasskeys: true, logs: logs);
        using var authenticator = new TestAuthenticator();

        var code = await PasskeyEndpointsTests.RequestCodeAsync(web, "new@example.com");
        (await PasskeyEndpointsTests.RegisterAsync(web, authenticator, new { email = "new@example.com", code }))
            .EnsureSuccessStatusCode();

        AssertNoneLogged(logs, [code, web.GetRefreshToken()]);
    }
}
