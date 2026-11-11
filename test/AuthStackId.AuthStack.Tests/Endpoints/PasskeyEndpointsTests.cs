using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>Both ceremonies end to end against InMemory stores, with TestAuthenticator signing real
/// P-256 responses for Fido2 to verify.</summary>
public class PasskeyEndpointsTests
{
    internal static Task<TestWebApp> CreateAppAsync() =>
        TestWebApp.CreateAsync(includeMagicLink: true, includePasskeys: true);

    internal static async Task<AuthStackUser> SeedUserAsync(TestWebApp web, string email, string? lockedAt = null)
    {
        using var scope = web.GetServiceScope();
        var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
        return await users.CreateAsync(new AuthStackUser
        {
            UserId = Guid.NewGuid().ToString("N"),
            Email = email,
            Name = "Seeded User",
            CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
            LastLoginAt = DateTimeOffset.UtcNow.ToString("O"),
            LockedAt = lockedAt,
        });
    }

    internal static async Task<string> RequestCodeAsync(TestWebApp web, string email)
    {
        var sent = web.EmailSender!.Sent.Count;
        var response = await web.Client.PostAsJsonAsync("/authstack/passkey/register/code", new { email });
        response.EnsureSuccessStatusCode();
        return Regex.Match(web.EmailSender.Sent[sent].Text!, @"\b(\d{6})\b").Groups[1].Value;
    }

    internal static async Task<JsonElement> ReadJsonAsync(HttpResponseMessage response) =>
        await response.Content.ReadFromJsonAsync<JsonElement>();

    internal static async Task<HttpResponseMessage> RegisterAsync(
        TestWebApp web, TestAuthenticator authenticator, object beginBody)
    {
        var begin = await web.Client.PostAsJsonAsync("/authstack/passkey/register/begin", beginBody);
        begin.EnsureSuccessStatusCode();
        var json = await ReadJsonAsync(begin);
        return await web.Client.PostAsJsonAsync("/authstack/passkey/register/complete", new
        {
            challengeId = json.GetProperty("challengeId").GetString(),
            credential = authenticator.Create(json.GetProperty("options")),
        });
    }

    internal static async Task<HttpResponseMessage> RegisterByCodeAsync(TestWebApp web, TestAuthenticator authenticator, string email)
    {
        var code = await RequestCodeAsync(web, email);
        return await RegisterAsync(web, authenticator, new { email, code });
    }

    internal static async Task<HttpResponseMessage> SignInAsync(TestWebApp web, TestAuthenticator authenticator)
    {
        var begin = await web.Client.PostAsync("/authstack/passkey/login/begin", null);
        begin.EnsureSuccessStatusCode();
        var json = await ReadJsonAsync(begin);
        return await web.Client.PostAsJsonAsync("/authstack/passkey/login/complete", new
        {
            challengeId = json.GetProperty("challengeId").GetString(),
            credential = authenticator.Get(json.GetProperty("options")),
        });
    }

    internal static string SubjectOf(string accessToken) =>
        new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler().ReadJwtToken(accessToken).Subject;

    // ── Sign-up by email code ────────────────────────────────────────────────

    [Fact]
    public async Task Register_NewEmailWithCode_CreatesAccountAndSignsIn()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();

        var response = await RegisterByCodeAsync(web, authenticator, "new@example.com");

        response.EnsureSuccessStatusCode();
        var body = await ReadJsonAsync(response);
        Assert.False(string.IsNullOrEmpty(body.GetProperty("accessToken").GetString()));
        Assert.NotNull(web.GetRefreshToken());
        var (user, provider, isNew) = Assert.Single(web.Hooks.SignInCalls);
        Assert.Equal("new@example.com", user.Email);
        Assert.Equal("passkey", provider);
        Assert.True(isNew);
    }

    [Fact]
    public async Task Register_ExistingEmailWithCode_AddsPasskeyToThatAccount()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        var seeded = await SeedUserAsync(web, "known@example.com");

        var response = await RegisterByCodeAsync(web, authenticator, "known@example.com");

        response.EnsureSuccessStatusCode();
        Assert.Equal(seeded.UserId, SubjectOf((await ReadJsonAsync(response)).GetProperty("accessToken").GetString()!));
        Assert.False(web.Hooks.SignInCalls[0].IsNew);
    }

    [Fact]
    public async Task RegisterBegin_OptionsAskForDiscoverableVerifiedEs256OrRs256WithNoAttestation()
    {
        await using var web = await CreateAppAsync();
        var code = await RequestCodeAsync(web, "new@example.com");

        var begin = await web.Client.PostAsJsonAsync("/authstack/passkey/register/begin", new { email = "new@example.com", code });

        var options = (await ReadJsonAsync(begin)).GetProperty("options");
        Assert.Equal("localhost", options.GetProperty("rp").GetProperty("id").GetString());
        Assert.Equal("none", options.GetProperty("attestation").GetString());
        Assert.Equal("required", options.GetProperty("authenticatorSelection").GetProperty("residentKey").GetString());
        Assert.Equal("required", options.GetProperty("authenticatorSelection").GetProperty("userVerification").GetString());
        Assert.Equal([-7, -257], options.GetProperty("pubKeyCredParams").EnumerateArray().Select(p => p.GetProperty("alg").GetInt32()));
    }

    [Fact]
    public async Task RequestCode_AnswersTheSameForKnownUnknownAndLockedEmails()
    {
        await using var web = await CreateAppAsync();
        await SeedUserAsync(web, "known@example.com");
        await SeedUserAsync(web, "locked@example.com", lockedAt: DateTimeOffset.UtcNow.ToString("O"));

        var bodies = new List<string>();
        foreach (var email in new[] { "known@example.com", "unknown@example.com", "locked@example.com" })
        {
            var response = await web.Client.PostAsJsonAsync("/authstack/passkey/register/code", new { email });
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            bodies.Add(await response.Content.ReadAsStringAsync());
        }

        Assert.Single(bodies.Distinct());
        // The locked address gets no email, though its answer is the same.
        Assert.Equal(2, web.EmailSender!.Sent.Count);
    }

    [Theory]
    [InlineData("x <victim@example.com>")]
    [InlineData("\"x\" <victim@example.com>")]
    [InlineData("victim@example.com (note)")]
    public async Task Code_request_refuses_an_address_with_a_display_name_and_sends_nothing(string email)
    {
        // The same rule as the magic link: kept whole, each spelling would be another key for the
        // per-address send limit, and so another code to the same inbox.
        await using var web = await CreateAppAsync();

        var response = await web.Client.PostAsJsonAsync("/authstack/passkey/register/code", new { email });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_email", (await ReadJsonAsync(response)).GetProperty("error").GetString());
        Assert.Empty(web.EmailSender!.Sent);
    }

    [Fact]
    public async Task RequestCode_FourthRequestWithinTenMinutes_IsRateLimited()
    {
        await using var web = await CreateAppAsync();

        for (var i = 0; i < 3; i++)
            (await web.Client.PostAsJsonAsync("/authstack/passkey/register/code", new { email = "a@example.com" })).EnsureSuccessStatusCode();
        var fourth = await web.Client.PostAsJsonAsync("/authstack/passkey/register/code", new { email = "a@example.com" });

        Assert.Equal(HttpStatusCode.TooManyRequests, fourth.StatusCode);
        Assert.Equal("rate_limited", (await ReadJsonAsync(fourth)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task RequestCode_ConfiguredLimit_IsUsed()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeMagicLink: true,
            includePasskeys: true,
            extraConfig: new Dictionary<string, string?>
            {
                ["AuthStack:Providers:passkey:CodeSendLimit:MaxSends"] = "1",
            });

        (await web.Client.PostAsJsonAsync("/authstack/passkey/register/code", new { email = "a@example.com" })).EnsureSuccessStatusCode();
        var second = await web.Client.PostAsJsonAsync("/authstack/passkey/register/code", new { email = "a@example.com" });

        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
    }

    [Fact]
    public async Task CodeSendLimit_DefaultsToThreePerHour()
    {
        await using var web = await CreateAppAsync();
        using var scope = web.GetServiceScope();

        var limit = scope.ServiceProvider.GetRequiredService<IOptions<PasskeyOptions>>().Value.CodeSendLimit;

        Assert.Equal(3, limit.MaxSends);
        Assert.Equal(TimeSpan.FromHours(1), limit.Window);
    }

    [Theory]
    [InlineData("MaxSends")]
    [InlineData("WindowMinutes")]
    public async Task CodeSendLimit_BelowOne_IsRefusedAtStartup(string setting)
    {
        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => TestWebApp.CreateAsync(
            includeMagicLink: true,
            includePasskeys: true,
            extraConfig: new Dictionary<string, string?>
            {
                [$"AuthStack:Providers:passkey:CodeSendLimit:{setting}"] = "0",
            }));

        Assert.Contains($"CodeSendLimit {setting} must be greater than zero", error.Message);
    }

    [Fact]
    public async Task RegisterBegin_WrongCode_IsRefused()
    {
        await using var web = await CreateAppAsync();
        var code = await RequestCodeAsync(web, "a@example.com");
        var wrong = code == "000000" ? "111111" : "000000";

        var response = await web.Client.PostAsJsonAsync("/authstack/passkey/register/begin", new { email = "a@example.com", code = wrong });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("code_invalid", (await ReadJsonAsync(response)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task RegisterBegin_AfterFiveWrongTries_TheRightCodeIsVoid()
    {
        await using var web = await CreateAppAsync();
        var code = await RequestCodeAsync(web, "a@example.com");
        var wrong = code == "000000" ? "111111" : "000000";

        for (var i = 0; i < 5; i++)
            await web.Client.PostAsJsonAsync("/authstack/passkey/register/begin", new { email = "a@example.com", code = wrong });
        var right = await web.Client.PostAsJsonAsync("/authstack/passkey/register/begin", new { email = "a@example.com", code });

        Assert.Equal(HttpStatusCode.BadRequest, right.StatusCode);
    }

    [Fact]
    public async Task RegisterBegin_CodeIsSingleUse()
    {
        await using var web = await CreateAppAsync();
        var code = await RequestCodeAsync(web, "a@example.com");

        (await web.Client.PostAsJsonAsync("/authstack/passkey/register/begin", new { email = "a@example.com", code })).EnsureSuccessStatusCode();
        var again = await web.Client.PostAsJsonAsync("/authstack/passkey/register/begin", new { email = "a@example.com", code });

        Assert.Equal(HttpStatusCode.BadRequest, again.StatusCode);
    }

    [Fact]
    public async Task RegisterBegin_LockedAccountWithRightCode_IsRefused()
    {
        await using var web = await CreateAppAsync();
        await SeedUserAsync(web, "locked@example.com", lockedAt: DateTimeOffset.UtcNow.ToString("O"));
        // The endpoint sends no email to a locked address, so the code goes into the store directly.
        await PutCodeAsync(web, "locked@example.com", "123456");

        var response = await web.Client.PostAsJsonAsync("/authstack/passkey/register/begin", new { email = "locked@example.com", code = "123456" });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("user_locked", (await ReadJsonAsync(response)).GetProperty("error").GetString());
    }

    private const string TestJwtSecret = "test-secret-must-be-at-least-32-chars!!";

    // The code, hashed the way the endpoint hashes: with a key of its own, derived from JwtSecret.
    private static string HashedCode(string email, string code, bool keyedWithTheSecretItself = false)
    {
        var secret = System.Text.Encoding.UTF8.GetBytes(TestJwtSecret);
        var key = keyedWithTheSecretItself
            ? secret
            : System.Security.Cryptography.HMACSHA256.HashData(secret, "authstack-passkey-email-code"u8);
        return Convert.ToHexString(System.Security.Cryptography.HMACSHA256.HashData(
            key, System.Text.Encoding.UTF8.GetBytes($"passkey-email-code:{email}:{code}"))).ToLowerInvariant();
    }

    // Stores a known code for an address the endpoint won't email, hashed the way the endpoint hashes.
    private static async Task PutCodeAsync(TestWebApp web, string email, string code, bool keyedWithTheSecretItself = false)
    {
        using var scope = web.GetServiceScope();
        var store = scope.ServiceProvider.GetRequiredService<IAuthStackChallengeStore>();
        await store.PutEmailCodeAsync(
            email, HashedCode(email, code, keyedWithTheSecretItself), DateTimeOffset.UtcNow.AddMinutes(10), new PasskeyOptions().CodeSendLimit);
    }

    [Fact]
    public async Task Register_RefusesACodeHashedWithJwtSecretItself()
    {
        // The code table is keyed with a key derived for this purpose. A hash made with JwtSecret
        // directly, the key an app's own JWT setup may use, does not match.
        await using var web = await CreateAppAsync();
        await PutCodeAsync(web, "a@example.com", "123456", keyedWithTheSecretItself: true);

        var response = await web.Client.PostAsJsonAsync("/authstack/passkey/register/begin", new { email = "a@example.com", code = "123456" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    // ── Adding a passkey while signed in ─────────────────────────────────────

    [Fact]
    public async Task Register_SignedInUser_AddsPasskeyThenSignsInToTheSameAccount()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        var seeded = await SeedUserAsync(web, "oauth@example.com");
        web.UseBearerToken(await web.IssueAdminTokenAsync(seeded.UserId, seeded.Email, seeded.Name));

        var added = await RegisterAsync(web, authenticator, new { });
        web.UseBearerToken(null);
        var signedIn = await SignInAsync(web, authenticator);

        Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        signedIn.EnsureSuccessStatusCode();
        Assert.Equal(seeded.UserId, SubjectOf((await ReadJsonAsync(signedIn)).GetProperty("accessToken").GetString()!));
    }

    [Fact]
    public async Task RegisterBegin_WithNoCodeAndNoSession_IsRefused()
    {
        await using var web = await CreateAppAsync();

        var response = await web.Client.PostAsJsonAsync("/authstack/passkey/register/begin", new { });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("sign_in_required", (await ReadJsonAsync(response)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task RegisterBegin_SignedInUser_ExcludesTheirExistingPasskeys()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        var seeded = await SeedUserAsync(web, "oauth@example.com");
        web.UseBearerToken(await web.IssueAdminTokenAsync(seeded.UserId, seeded.Email, seeded.Name));
        (await RegisterAsync(web, authenticator, new { })).EnsureSuccessStatusCode();

        var begin = await web.Client.PostAsJsonAsync("/authstack/passkey/register/begin", new { });

        var excluded = (await ReadJsonAsync(begin)).GetProperty("options").GetProperty("excludeCredentials");
        Assert.Equal(
            System.Buffers.Text.Base64Url.EncodeToString(authenticator.CredentialId),
            Assert.Single(excluded.EnumerateArray()).GetProperty("id").GetString());
    }

    // ── Sign-in ──────────────────────────────────────────────────────────────

    [Fact]
    public async Task SignIn_RegisteredPasskey_IssuesPasskeySession()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        (await RegisterByCodeAsync(web, authenticator, "a@example.com")).EnsureSuccessStatusCode();
        web.SetRefreshToken("none");

        var response = await SignInAsync(web, authenticator);

        response.EnsureSuccessStatusCode();
        using var scope = web.GetServiceScope();
        var session = await scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>().GetAsync(web.GetRefreshToken()!);
        Assert.Equal("passkey", session!.Provider);
        Assert.False(web.Hooks.SignInCalls[^1].IsNew);
    }

    [Fact]
    public async Task LoginBegin_NamesNoCredentials()
    {
        await using var web = await CreateAppAsync();

        var response = await web.Client.PostAsync("/authstack/passkey/login/begin", null);

        var options = (await ReadJsonAsync(response)).GetProperty("options");
        Assert.Empty(options.GetProperty("allowCredentials").EnumerateArray());
        Assert.Equal("required", options.GetProperty("userVerification").GetString());
        Assert.Equal("localhost", options.GetProperty("rpId").GetString());
    }

    [Fact]
    public async Task SignIn_UnregisteredPasskey_IsRefused()
    {
        await using var web = await CreateAppAsync();
        using var stranger = new TestAuthenticator { UserHandle = "nobody"u8.ToArray() };

        var response = await SignInAsync(web, stranger);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("passkey_unknown", (await ReadJsonAsync(response)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task SignIn_UserHandleOfAnotherAccount_IsRefused()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        (await RegisterByCodeAsync(web, authenticator, "a@example.com")).EnsureSuccessStatusCode();
        var other = await SeedUserAsync(web, "b@example.com");
        authenticator.UserHandle = System.Text.Encoding.UTF8.GetBytes(other.UserId);

        var response = await SignInAsync(web, authenticator);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("passkey_invalid", (await ReadJsonAsync(response)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task SignIn_FromAnotherOrigin_IsRefused()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        (await RegisterByCodeAsync(web, authenticator, "a@example.com")).EnsureSuccessStatusCode();
        // The same key, signing for a page on another origin — what a phishing page would relay.
        authenticator.Origin = "https://evil.example";

        var response = await SignInAsync(web, authenticator);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task SignIn_ChallengeIsSingleUse()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        (await RegisterByCodeAsync(web, authenticator, "a@example.com")).EnsureSuccessStatusCode();

        var begin = await ReadJsonAsync(await web.Client.PostAsync("/authstack/passkey/login/begin", null));
        var body = new
        {
            challengeId = begin.GetProperty("challengeId").GetString(),
            credential = authenticator.Get(begin.GetProperty("options")),
        };
        (await web.Client.PostAsJsonAsync("/authstack/passkey/login/complete", body)).EnsureSuccessStatusCode();
        var replay = await web.Client.PostAsJsonAsync("/authstack/passkey/login/complete", body);

        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
        Assert.Equal("challenge_invalid", (await ReadJsonAsync(replay)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task SignIn_CounterThatDoesNotRise_IsRefusedAndAudited()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator { SignCount = 5 };
        var registered = await RegisterByCodeAsync(web, authenticator, "a@example.com");
        var userId = SubjectOf((await ReadJsonAsync(registered)).GetProperty("accessToken").GetString()!);

        authenticator.SignCount = 6;
        (await SignInAsync(web, authenticator)).EnsureSuccessStatusCode();
        var cloned = await SignInAsync(web, authenticator);

        Assert.Equal(HttpStatusCode.Unauthorized, cloned.StatusCode);
        using var scope = web.GetServiceScope();
        var audit = await scope.ServiceProvider.GetRequiredService<IAuthStackAuditStore>().GetForUserAsync(userId);
        Assert.Equal("passkey_counter_rejected", Assert.Single(audit).Action);
    }

    [Fact]
    public async Task SignIn_CounterOfZeroThroughout_IsAccepted()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        (await RegisterByCodeAsync(web, authenticator, "a@example.com")).EnsureSuccessStatusCode();

        (await SignInAsync(web, authenticator)).EnsureSuccessStatusCode();
        var second = await SignInAsync(web, authenticator);

        second.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task SignIn_LockedUser_IsRefused()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        var registered = await RegisterByCodeAsync(web, authenticator, "a@example.com");
        var userId = SubjectOf((await ReadJsonAsync(registered)).GetProperty("accessToken").GetString()!);
        using (var scope = web.GetServiceScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
            var user = (await users.GetAsync(userId))!;
            user.LockedAt = DateTimeOffset.UtcNow.ToString("O");
            await users.SaveAsync(user);
        }

        var response = await SignInAsync(web, authenticator);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    // ── PRF ──────────────────────────────────────────────────────────────────

    private static Task<TestWebApp> CreatePrfAppAsync() =>
        TestWebApp.CreateAsync(
            includeMagicLink: true,
            includePasskeys: true,
            extraConfig: new Dictionary<string, string?> { ["AuthStack:Providers:passkey:EnablePrf"] = "true" });

    // SHA-256 of "authstack-prf-v1:" and the RP ID, computed here rather than borrowed from the
    // endpoint, so a change to the scheme shows up as a failure.
    private static readonly string ExpectedPrfSalt = System.Buffers.Text.Base64Url.EncodeToString(
        System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("authstack-prf-v1:localhost")));

    [Fact]
    public async Task RegisterBegin_WithEnablePrf_AsksForPrfWithTheAppSalt()
    {
        await using var web = await CreatePrfAppAsync();
        var code = await RequestCodeAsync(web, "new@example.com");

        var begin = await web.Client.PostAsJsonAsync("/authstack/passkey/register/begin", new { email = "new@example.com", code });

        var options = (await ReadJsonAsync(begin)).GetProperty("options");
        Assert.Equal(ExpectedPrfSalt,
            options.GetProperty("extensions").GetProperty("prf").GetProperty("eval").GetProperty("first").GetString());
    }

    [Fact]
    public async Task LoginBegin_WithEnablePrf_AsksForPrfWithTheSameSalt()
    {
        await using var web = await CreatePrfAppAsync();

        var response = await web.Client.PostAsync("/authstack/passkey/login/begin", null);

        var options = (await ReadJsonAsync(response)).GetProperty("options");
        Assert.Equal(ExpectedPrfSalt,
            options.GetProperty("extensions").GetProperty("prf").GetProperty("eval").GetProperty("first").GetString());
    }

    [Fact]
    public async Task Begin_WithoutEnablePrf_AsksForNoPrf()
    {
        await using var web = await CreateAppAsync();
        var code = await RequestCodeAsync(web, "new@example.com");

        var register = (await ReadJsonAsync(await web.Client.PostAsJsonAsync(
            "/authstack/passkey/register/begin", new { email = "new@example.com", code }))).GetProperty("options");
        var login = (await ReadJsonAsync(await web.Client.PostAsync("/authstack/passkey/login/begin", null))).GetProperty("options");

        Assert.False(register.TryGetProperty("extensions", out var registerExtensions) && registerExtensions.TryGetProperty("prf", out _));
        Assert.False(login.TryGetProperty("extensions", out var loginExtensions) && loginExtensions.TryGetProperty("prf", out _));
    }

    [Fact]
    public async Task RegisterAndSignIn_WithEnablePrf_VerifyWithPrfEnabledInTheResults()
    {
        await using var web = await CreatePrfAppAsync();
        using var authenticator = new TestAuthenticator { ClientExtensionResults = new { prf = new { enabled = true } } };

        var registered = await RegisterByCodeAsync(web, authenticator, "a@example.com");
        authenticator.ClientExtensionResults = new { prf = new { } };
        web.SetRefreshToken("none");
        var signedIn = await SignInAsync(web, authenticator);

        registered.EnsureSuccessStatusCode();
        signedIn.EnsureSuccessStatusCode();
    }

    // ── Sessions ─────────────────────────────────────────────────────────────

    [Fact]
    public async Task PasskeySession_RefreshesRotatesAndLogsOutLikeAnyOther()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        (await SignInAfterRegistrationAsync(web, authenticator)).EnsureSuccessStatusCode();
        var first = web.GetRefreshToken();

        var refreshed = await web.Client.PostAsync("/authstack/refresh", null);
        var rotated = web.GetRefreshToken();
        var loggedOut = await web.Client.PostAsync("/authstack/logout", null);
        web.SetRefreshToken(rotated!);
        var afterLogout = await web.Client.PostAsync("/authstack/refresh", null);

        refreshed.EnsureSuccessStatusCode();
        Assert.NotEqual(first, rotated);
        Assert.Equal(HttpStatusCode.NoContent, loggedOut.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, afterLogout.StatusCode);
    }

    private static async Task<HttpResponseMessage> SignInAfterRegistrationAsync(TestWebApp web, TestAuthenticator authenticator)
    {
        (await RegisterByCodeAsync(web, authenticator, "a@example.com")).EnsureSuccessStatusCode();
        return await SignInAsync(web, authenticator);
    }

    [Fact]
    public async Task Providers_ListsPasskey()
    {
        await using var web = await CreateAppAsync();

        var providers = await ReadJsonAsync(await web.Client.GetAsync("/authstack/providers"));

        Assert.Contains(providers.EnumerateArray(), p => p.GetProperty("id").GetString() == "passkey");
    }

    [Fact]
    public async Task PasskeyRoutes_AreNotMappedWhenNotConfigured()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        var response = await web.Client.PostAsync("/authstack/passkey/login/begin", null);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }
}
