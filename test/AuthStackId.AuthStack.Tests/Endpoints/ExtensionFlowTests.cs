using System.Collections.Specialized;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Exceptions;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>The extension flow: ext-connect, the callback's redirect to the extension's own redirect
/// URI, and the exchange that only the holder of the extension's PKCE verifier can make.</summary>
public class ExtensionFlowTests
{
    private const string RedirectUri = "https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/";

    private static Task<TestWebApp> CreateAppAsync(string redirectUri = RedirectUri, CapturingLoggerProvider? logs = null) =>
        TestWebApp.CreateAsync(
            flows: AuthFlows.Web | AuthFlows.Extension,
            logs: logs,
            extraConfig: new Dictionary<string, string?> { ["AuthStack:ExtensionRedirectUris:0"] = redirectUri });

    /// <summary>A PKCE code verifier, made the way an extension makes one: 32 random bytes, base64url.</summary>
    private static string NewVerifier() => Base64Url(RandomNumberGenerator.GetBytes(32));

    /// <summary>The S256 challenge of a verifier, worked out here rather than by the code under test.</summary>
    private static string ChallengeOf(string verifier) =>
        Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string ConnectUrl(string state, string? redirectUri = RedirectUri, string provider = "test")
    {
        var url = $"/authstack/oauth/ext-connect?provider={provider}&state={Uri.EscapeDataString(state)}";
        return redirectUri is null ? url : $"{url}&redirect_uri={Uri.EscapeDataString(redirectUri)}";
    }

    private static NameValueCollection Query(Uri uri) => System.Web.HttpUtility.ParseQueryString(uri.Query);

    /// <summary>Runs ext-connect, then the provider's return to the callback, in the browser behind
    /// <see cref="TestWebApp.Client"/>, and returns where the callback sent that browser.</summary>
    private static async Task<Uri> SignInAsync(TestWebApp web, string challenge, string redirectUri = RedirectUri)
    {
        var connect = await web.Client.GetAsync(
            ConnectUrl(challenge, redirectUri), HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal(HttpStatusCode.Redirect, connect.StatusCode);
        var internalState = Query(connect.Headers.Location!)["state"]!;

        var callback = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(internalState)}",
            HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        return callback.Headers.Location!;
    }

    private static Task<HttpResponseMessage> ExchangeAsync(HttpClient client, string state, string? verifier = null) =>
        client.PostAsJsonAsync("/authstack/exchange", new { state, verifier });

    private static async Task<string?> ErrorCodeAsync(HttpResponseMessage response) =>
        (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString();

    [Theory]
    [InlineData("/welcome", "/welcome")]
    [InlineData("https://evil.example/phish", null)]
    public async Task The_destination_a_hook_chose_reaches_the_extension_only_when_it_passes(string chosen, string? expected)
    {
        await using var web = await CreateAppAsync();
        web.Hooks.RedirectTo = chosen;
        var verifier = NewVerifier();
        var nonce = Query(await SignInAsync(web, ChallengeOf(verifier)))["nonce"]!;

        var response = await ExchangeAsync(web.CreateBareClient(), nonce, verifier);

        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(expected, body.TryGetProperty("redirectUrl", out var url) ? url.GetString() : null);
    }

    [Fact]
    public async Task The_key_an_extension_sign_in_is_kept_under_redeems_nothing_without_the_verifier()
    {
        // The challenge is no secret: it is ext-connect's query, and inside the callback's state token,
        // both in a host's request log. Someone who has the nonce as well can work out the key the
        // sign-in is kept under. Named as the state, that key is no sign-in: only the verifier redeems it.
        await using var web = await CreateAppAsync();
        var verifier = NewVerifier();
        var challenge = ChallengeOf(verifier);
        var nonce = Query(await SignInAsync(web, challenge))["nonce"]!;
        var storeKey = "ext:" + Base64Url(SHA256.HashData(Encoding.UTF8.GetBytes($"{nonce}.{challenge}")));

        var response = await ExchangeAsync(web.CreateBareClient(), storeKey);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("token_invalid", await ErrorCodeAsync(response));
        // The sign-in is still there for the extension.
        (await ExchangeAsync(web.CreateBareClient(), nonce, verifier)).EnsureSuccessStatusCode();
    }

    // ── ext-connect ───────────────────────────────────────────────────────────

    [Fact]
    public async Task The_nonce_and_the_verifier_are_in_no_log_request_logging_included()
    {
        // Every category, so ASP.NET Core's request logging is on, as in a host that raises it to
        // Information. The verifier is the secret half of the sign-in, and goes in the body of /exchange.
        var logs = new CapturingLoggerProvider();
        await using var web = await CreateAppAsync(logs: logs);
        var verifier = NewVerifier();
        var nonce = Query(await SignInAsync(web, ChallengeOf(verifier)))["nonce"]!;

        (await ExchangeAsync(web.CreateBareClient(), nonce, verifier)).EnsureSuccessStatusCode();

        Assert.Contains(logs.Entries, e => e.Message.Contains("Request starting") && e.Message.Contains("/authstack/exchange"));
        foreach (var secret in new[] { nonce, verifier })
            Assert.True(logs.FindLeak(secret) is null, $"A secret reached the log: {logs.FindLeak(secret)?.Text}");
    }

    [Fact]
    public async Task ExtConnect_RedirectsToTheProvider()
    {
        await using var web = await CreateAppAsync();

        var response = await web.Client.GetAsync(
            ConnectUrl(ChallengeOf(NewVerifier())), HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("https://test.provider/authorize", response.Headers.Location!.ToString());
    }

    [Fact]
    public async Task ExtConnect_WhenTheProviderCannotBeReached_RedirectsToTheExtensionWithProviderError()
    {
        await using var web = await CreateAppAsync();
        web.Provider.AuthorizationUrlException =
            new InvalidOperationException("IDX20803: Unable to obtain configuration from the discovery endpoint.");

        var response = await web.Client.GetAsync(
            ConnectUrl(ChallengeOf(NewVerifier())), HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!;
        Assert.Equal(RedirectUri, location.GetLeftPart(UriPartial.Path));
        Assert.Equal("provider_error", Query(location)["error"]);
        Assert.Equal("test", Query(location)["provider"]);
    }

    [Theory]
    [InlineData("")]
    [InlineData("ext-state-token-123")]                          // a caller-chosen state, as before
    [InlineData("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP")]   // 42 characters, one short
    [InlineData("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP+")]  // 43, but not base64url
    public async Task ExtConnect_StateThatIsNotAnS256Challenge_IsRefused(string state)
    {
        await using var web = await CreateAppAsync();

        var response = await web.Client.GetAsync(ConnectUrl(state));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("validation_error", await ErrorCodeAsync(response));
    }

    [Theory]
    [InlineData("https://attacker.example/")]
    [InlineData("https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org")]    // no trailing slash
    [InlineData("https://ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP.chromiumapp.org/")]   // other casing
    [InlineData("https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/x")]  // a path never listed
    public async Task ExtConnect_RedirectUriNotConfigured_IsRefusedAndNeverRedirectedTo(string redirectUri)
    {
        await using var web = await CreateAppAsync();

        var response = await web.Client.GetAsync(ConnectUrl(ChallengeOf(NewVerifier()), redirectUri));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.Equal("validation_error", await ErrorCodeAsync(response));
    }

    [Fact]
    public async Task ExtConnect_WithoutRedirectUri_IsRefused()
    {
        await using var web = await CreateAppAsync();

        var response = await web.Client.GetAsync(ConnectUrl(ChallengeOf(NewVerifier()), redirectUri: null));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task ExtConnect_UnknownProvider_IsRefused()
    {
        await using var web = await CreateAppAsync();

        var response = await web.Client.GetAsync(ConnectUrl(ChallengeOf(NewVerifier()), provider: "unknown"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("provider_unknown", await ErrorCodeAsync(response));
    }

    [Fact]
    public async Task ExtConnect_WhenExtensionFlowDisabled_IsNotFound()
    {
        await using var web = await TestWebApp.CreateAsync(flows: AuthFlows.Web);

        var response = await web.Client.GetAsync(ConnectUrl(ChallengeOf(NewVerifier())));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Startup_ExtensionFlowWithoutRedirectUris_Fails()
    {
        var ex = await Assert.ThrowsAsync<OptionsValidationException>(
            () => TestWebApp.CreateAsync(flows: AuthFlows.Web | AuthFlows.Extension));

        Assert.Contains(ex.Failures, f => f.Contains("ExtensionRedirectUris"));
    }

    // ── The callback sends the result to the extension ────────────────────────

    [Fact]
    public async Task Callback_SendsAOneTimeNonceToTheExtensionsRedirectUri()
    {
        await using var web = await CreateAppAsync();

        var location = await SignInAsync(web, ChallengeOf(NewVerifier()));

        Assert.Equal(RedirectUri, location.GetLeftPart(UriPartial.Path));
        Assert.False(string.IsNullOrEmpty(Query(location)["nonce"]));
        Assert.Null(Query(location)["error"]);
    }

    [Fact]
    public async Task Callback_RedirectUriWithAQuery_KeepsItAndAddsTheNonce()
    {
        const string withQuery = "https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/callback?app=notes";
        await using var web = await CreateAppAsync(withQuery);

        var location = await SignInAsync(web, ChallengeOf(NewVerifier()), withQuery);

        Assert.Equal("notes", Query(location)["app"]);
        Assert.False(string.IsNullOrEmpty(Query(location)["nonce"]));
    }

    // ── The exchange is bound to the verifier ─────────────────────────────────

    [Fact]
    public async Task Exchange_WithTheVerifier_HandsOverTheSessionOnce()
    {
        await using var web = await CreateAppAsync();
        var verifier = NewVerifier();
        var nonce = Query(await SignInAsync(web, ChallengeOf(verifier)))["nonce"]!;

        var response = await ExchangeAsync(web.Client, nonce, verifier);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("ok", json.GetProperty("status").GetString());
        Assert.NotEmpty(json.GetProperty("accessToken").GetString()!);
        Assert.Contains(response.Headers.GetValues("Set-Cookie"), c => c.StartsWith("auth_rt="));

        var again = await ExchangeAsync(web.Client, nonce, verifier);
        Assert.Equal(HttpStatusCode.NotFound, again.StatusCode);
    }

    [Fact]
    public async Task Exchange_WithoutTheVerifier_GetsNothingAndLeavesTheSignInForTheExtension()
    {
        await using var web = await CreateAppAsync();
        var verifier = NewVerifier();
        var nonce = Query(await SignInAsync(web, ChallengeOf(verifier)))["nonce"]!;

        var without = await ExchangeAsync(web.CreateBareClient(), nonce);
        Assert.Equal(HttpStatusCode.NotFound, without.StatusCode);
        Assert.Equal("token_invalid", await ErrorCodeAsync(without));
        Assert.False(without.Headers.Contains("Set-Cookie"));

        var real = await ExchangeAsync(web.Client, nonce, verifier);
        Assert.Equal(HttpStatusCode.OK, real.StatusCode);
    }

    [Fact]
    public async Task Exchange_WithAWrongVerifier_GetsNothingAndLeavesTheSignInForTheExtension()
    {
        await using var web = await CreateAppAsync();
        var verifier = NewVerifier();
        var nonce = Query(await SignInAsync(web, ChallengeOf(verifier)))["nonce"]!;

        var wrong = await ExchangeAsync(web.CreateBareClient(), nonce, NewVerifier());
        Assert.Equal(HttpStatusCode.NotFound, wrong.StatusCode);
        Assert.Equal("token_invalid", await ErrorCodeAsync(wrong));
        Assert.False(wrong.Headers.Contains("Set-Cookie"));

        var real = await ExchangeAsync(web.Client, nonce, verifier);
        Assert.Equal(HttpStatusCode.OK, real.StatusCode);
    }

    [Fact]
    public async Task Exchange_WithTheChallengeInPlaceOfTheVerifier_GetsNothing()
    {
        // The challenge travels in the ext-connect URL, where others may see it. It must not open
        // the exchange on its own.
        await using var web = await CreateAppAsync();
        var challenge = ChallengeOf(NewVerifier());
        var nonce = Query(await SignInAsync(web, challenge))["nonce"]!;

        var response = await ExchangeAsync(web.CreateBareClient(), nonce, challenge);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    // ── A sign-in started in someone else's browser ───────────────────────────

    [Fact]
    public async Task SignInStartedInSomeoneElsesBrowser_GetsWhoeverStartedItNothing()
    {
        // The attacker makes a verifier and sends a signed-in person a link to ext-connect with its
        // challenge. The provider signs a returning user in without a prompt, so one click runs the
        // whole flow in that person's browser.
        await using var web = await CreateAppAsync();
        using var attacker = web.CreateBareClient();
        var attackerVerifier = NewVerifier();
        var challenge = ChallengeOf(attackerVerifier);

        // The result can't be sent anywhere the attacker reads: ext-connect refuses any redirect URI
        // but the configured extension's.
        var ownRedirect = await attacker.GetAsync(ConnectUrl(challenge, "https://attacker.example/"));
        Assert.Equal(HttpStatusCode.BadRequest, ownRedirect.StatusCode);

        // So the person's browser runs the flow to the extension's redirect URI, and the nonce stays
        // there, in their browser.
        var location = await SignInAsync(web, challenge);
        Assert.Equal(RedirectUri, location.GetLeftPart(UriPartial.Path));

        // Polling /exchange with everything the attacker holds, from a machine with none of the
        // person's cookies, gets nothing: the state they chose was never a key, and without the
        // nonce no verifier helps.
        foreach (var (state, verifier) in new (string, string?)[] { (challenge, null), (challenge, attackerVerifier) })
        {
            var poll = await ExchangeAsync(attacker, state, verifier);
            Assert.Equal(HttpStatusCode.NotFound, poll.StatusCode);
            Assert.False(poll.Headers.Contains("Set-Cookie"));
        }
    }

    // ── A failed sign-in reaches the extension ────────────────────────────────

    [Fact]
    public async Task A_sign_in_cancelled_at_the_provider_reaches_the_extension_as_provider_denied()
    {
        // launchWebAuthFlow waits on the extension's redirect URI. A cancel that answered a
        // bodyless 400 on the API origin left its window showing that until the person closed it.
        await using var web = await CreateAppAsync();
        var connect = await web.Client.GetAsync(
            ConnectUrl(ChallengeOf(NewVerifier())), HttpCompletionOption.ResponseHeadersRead);
        var internalState = Query(connect.Headers.Location!)["state"]!;

        var callback = await web.Client.GetAsync(
            $"/authstack/oauth/callback?error=access_denied&state={Uri.EscapeDataString(internalState)}",
            HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        var location = callback.Headers.Location!;
        Assert.Equal(RedirectUri, location.GetLeftPart(UriPartial.Path));
        Assert.Equal("provider_denied", Query(location)["error"]);
        Assert.Equal("test", Query(location)["provider"]);
        Assert.Null(Query(location)["nonce"]);
    }

    [Fact]
    public async Task Callback_RefusedSignIn_ReportsTheCodeToTheExtension()
    {
        await using var web = await CreateAppAsync();
        web.Provider.ExchangeException = new EmailVerificationException("test", "email_verified was 'absent'");

        var location = await SignInAsync(web, ChallengeOf(NewVerifier()));

        Assert.Equal(RedirectUri, location.GetLeftPart(UriPartial.Path));
        Assert.Equal("email_unverified", Query(location)["error"]);
        Assert.Equal("test", Query(location)["provider"]);
        Assert.Null(Query(location)["nonce"]);
    }

    [Fact]
    public async Task Callback_RefusedSignIn_NeverLeaksTheReasonToTheExtension()
    {
        await using var web = await CreateAppAsync();
        web.Provider.ExchangeException = new EmailVerificationException(
            "test", "tid '00000000-0000-0000-0000-000000000000' is not the consumer tenant");

        var location = await SignInAsync(web, ChallengeOf(NewVerifier()));

        Assert.DoesNotContain("tid", location.Query);
        Assert.DoesNotContain("consumer", location.Query);
    }

    [Fact]
    public async Task Callback_Replayed_ReportsStateReplayedToTheExtension()
    {
        // A failure before the code exchange, to prove the whole callback reports to the extension
        // and not just the branch that happens to run last.
        await using var web = await CreateAppAsync();
        var connect = await web.Client.GetAsync(
            ConnectUrl(ChallengeOf(NewVerifier())), HttpCompletionOption.ResponseHeadersRead);
        var internalState = Query(connect.Headers.Location!)["state"]!;
        var callbackUrl = $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(internalState)}";

        await web.Client.GetAsync(callbackUrl, HttpCompletionOption.ResponseHeadersRead);
        var replay = await web.Client.GetAsync(callbackUrl, HttpCompletionOption.ResponseHeadersRead);

        var location = replay.Headers.Location!;
        Assert.Equal(RedirectUri, location.GetLeftPart(UriPartial.Path));
        Assert.Equal("state_replayed", Query(location)["error"]);
    }

    // ── Nothing to poll ───────────────────────────────────────────────────────

    [Fact]
    public async Task Exchange_OfASignInStillAtTheProvider_IsNotFound()
    {
        // Before, this answered "pending". The entry only holds the provider's PKCE verifier, and a
        // state id anyone can read from the provider URL is no key to a session.
        await using var web = await CreateAppAsync();
        var connect = await web.Client.GetAsync(
            ConnectUrl(ChallengeOf(NewVerifier())), HttpCompletionOption.ResponseHeadersRead);
        var internalState = Query(connect.Headers.Location!)["state"]!;
        string stateNonce;
        using (var scope = web.GetServiceScope())
            stateNonce = scope.ServiceProvider.GetRequiredService<IAuthService>().ValidateStateToken(internalState).Nonce;

        var response = await ExchangeAsync(web.CreateBareClient(), stateNonce);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Exchange_UnknownState_IsNotFound()
    {
        await using var web = await CreateAppAsync();

        var response = await ExchangeAsync(web.Client, "does-not-exist", NewVerifier());

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }
}
