using System.Formats.Cbor;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Fido2NetLib.Objects;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>Both ceremonies end to end against InMemory stores, with TestAuthenticator signing real
/// P-256 or RSA responses for Fido2 to verify.</summary>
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

    internal static async Task<JsonElement> ReadJsonAsync(HttpResponseMessage response) =>
        await response.Content.ReadFromJsonAsync<JsonElement>();

    /// <summary>Both steps of adding a passkey, as whoever the client's bearer token names.</summary>
    internal static async Task<HttpResponseMessage> RegisterAsync(TestWebApp web, TestAuthenticator authenticator)
    {
        var begin = await web.Client.PostAsync("/authstack/passkey/register/begin", null);
        begin.EnsureSuccessStatusCode();
        var json = await ReadJsonAsync(begin);
        return await web.Client.PostAsJsonAsync("/authstack/passkey/register/complete", new
        {
            challengeId = json.GetProperty("challengeId").GetString(),
            credential = authenticator.Create(json.GetProperty("options")),
        });
    }

    /// <summary>Seeds an account for the address and adds the authenticator's passkey to it, signed in
    /// as that account the way a person who signed in by magic link or a provider is. The client is
    /// left with no bearer token, so what follows is a fresh visit.</summary>
    internal static async Task<AuthStackUser> AddPasskeyAsync(TestWebApp web, TestAuthenticator authenticator, string email)
    {
        var user = await SeedUserAsync(web, email);
        web.UseBearerToken(await web.IssueAdminTokenAsync(user.UserId, user.Email, user.Name));
        try
        {
            var added = await RegisterAsync(web, authenticator);
            Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        }
        finally
        {
            web.UseBearerToken(null);
        }
        return user;
    }

    /// <summary>The options of a register/begin made as a seeded account, signed in.</summary>
    private static async Task<JsonElement> RegisterOptionsAsync(TestWebApp web)
    {
        var user = await SeedUserAsync(web, "a@example.com");
        web.UseBearerToken(await web.IssueAdminTokenAsync(user.UserId, user.Email, user.Name));
        var begin = await web.Client.PostAsync("/authstack/passkey/register/begin", null);
        begin.EnsureSuccessStatusCode();
        return (await ReadJsonAsync(begin)).GetProperty("options");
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

    // ── Adding a passkey while signed in ─────────────────────────────────────

    [Fact]
    public async Task Register_SignedInUser_AddsPasskeyThenSignsInToTheSameAccount()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        var seeded = await SeedUserAsync(web, "oauth@example.com");
        web.UseBearerToken(await web.IssueAdminTokenAsync(seeded.UserId, seeded.Email, seeded.Name));

        var added = await RegisterAsync(web, authenticator);
        web.UseBearerToken(null);
        var signedIn = await SignInAsync(web, authenticator);

        Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        signedIn.EnsureSuccessStatusCode();
        Assert.Equal(seeded.UserId, SubjectOf((await ReadJsonAsync(signedIn)).GetProperty("accessToken").GetString()!));
    }

    [Fact]
    public async Task Register_SignedInUser_MakesNoSessionAndRunsNoSignInHook()
    {
        // The user already has a session: adding a passkey signs nobody in.
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();

        await AddPasskeyAsync(web, authenticator, "a@example.com");

        Assert.Null(web.GetRefreshToken());
        Assert.Empty(web.Hooks.SignInCalls);
    }

    [Fact]
    public async Task RegisterBegin_OptionsAskForDiscoverableVerifiedEs256OrRs256WithNoAttestation()
    {
        await using var web = await CreateAppAsync();

        var options = await RegisterOptionsAsync(web);

        Assert.Equal("localhost", options.GetProperty("rp").GetProperty("id").GetString());
        Assert.Equal("a@example.com", options.GetProperty("user").GetProperty("name").GetString());
        Assert.Equal("none", options.GetProperty("attestation").GetString());
        Assert.Equal("required", options.GetProperty("authenticatorSelection").GetProperty("residentKey").GetString());
        Assert.Equal("required", options.GetProperty("authenticatorSelection").GetProperty("userVerification").GetString());
        Assert.Equal([-7, -257], options.GetProperty("pubKeyCredParams").EnumerateArray().Select(p => p.GetProperty("alg").GetInt32()));
    }

    [Fact]
    public async Task RegisterBegin_WithNoSession_IsRefused()
    {
        await using var web = await CreateAppAsync();

        var response = await web.Client.PostAsync("/authstack/passkey/register/begin", null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("sign_in_required", (await ReadJsonAsync(response)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task RegisterBegin_IgnoresAnEmailAndCodeInTheBody_AndStillNeedsASession()
    {
        // Sign-up by an emailed code is gone: an address in the body proves nothing and makes nothing.
        await using var web = await CreateAppAsync();
        await SeedUserAsync(web, "known@example.com");

        var response = await web.Client.PostAsJsonAsync(
            "/authstack/passkey/register/begin", new { email = "known@example.com", code = "123456" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("sign_in_required", (await ReadJsonAsync(response)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task RegisterBegin_WithATokenForAnAccountThatIsGone_IsRefused()
    {
        await using var web = await CreateAppAsync();
        web.UseBearerToken(await web.IssueAdminTokenAsync("gone", "gone@example.com", "Gone"));

        var response = await web.Client.PostAsync("/authstack/passkey/register/begin", null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("sign_in_required", (await ReadJsonAsync(response)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task RegisterBegin_LockedSignedInUser_IsRefused()
    {
        await using var web = await CreateAppAsync();
        var locked = await SeedUserAsync(web, "locked@example.com", lockedAt: DateTimeOffset.UtcNow.ToString("O"));
        web.UseBearerToken(await web.IssueAdminTokenAsync(locked.UserId, locked.Email, locked.Name));

        var response = await web.Client.PostAsync("/authstack/passkey/register/begin", null);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("user_locked", (await ReadJsonAsync(response)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task RegisterComplete_UserLockedSinceBegin_IsRefusedAndStoresNoPasskey()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        var user = await SeedUserAsync(web, "a@example.com");
        web.UseBearerToken(await web.IssueAdminTokenAsync(user.UserId, user.Email, user.Name));
        var begin = await ReadJsonAsync(await web.Client.PostAsync("/authstack/passkey/register/begin", null));
        using (var scope = web.GetServiceScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
            user.LockedAt = DateTimeOffset.UtcNow.ToString("O");
            await users.SaveAsync(user);
        }

        var response = await web.Client.PostAsJsonAsync("/authstack/passkey/register/complete", new
        {
            challengeId = begin.GetProperty("challengeId").GetString(),
            credential = authenticator.Create(begin.GetProperty("options")),
        });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        using var check = web.GetServiceScope();
        Assert.Empty(await check.ServiceProvider.GetRequiredService<IAuthStackCredentialStore>().GetForUserAsync(user.UserId));
    }

    [Fact]
    public async Task RegisterComplete_WithASignInChallenge_IsRefused()
    {
        // A login/begin challenge names no user, so it can't make an account or add a passkey to one.
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        var login = await ReadJsonAsync(await web.Client.PostAsync("/authstack/passkey/login/begin", null));
        var register = await RegisterOptionsAsync(web);

        var response = await web.Client.PostAsJsonAsync("/authstack/passkey/register/complete", new
        {
            challengeId = login.GetProperty("challengeId").GetString(),
            credential = authenticator.Create(register),
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("challenge_invalid", (await ReadJsonAsync(response)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task CodeRoute_IsNotServed()
    {
        // A passkey is added once signed in, so there is no route that emails a code to sign up with.
        await using var web = await CreateAppAsync();

        var response = await web.Client.PostAsJsonAsync("/authstack/passkey/register/code", new { email = "a@example.com" });

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Empty(web.EmailSender!.Sent);
    }

    [Fact]
    public async Task RegisterBegin_SignedInUser_ExcludesTheirExistingPasskeys()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        var seeded = await SeedUserAsync(web, "oauth@example.com");
        web.UseBearerToken(await web.IssueAdminTokenAsync(seeded.UserId, seeded.Email, seeded.Name));
        (await RegisterAsync(web, authenticator)).EnsureSuccessStatusCode();

        var begin = await web.Client.PostAsync("/authstack/passkey/register/begin", null);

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
        await AddPasskeyAsync(web, authenticator, "a@example.com");

        var response = await SignInAsync(web, authenticator);

        response.EnsureSuccessStatusCode();
        using var scope = web.GetServiceScope();
        var session = await scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>().GetAsync(web.GetRefreshToken()!);
        Assert.Equal("passkey", session!.Provider);
        Assert.False(Assert.Single(web.Hooks.SignInCalls).IsNew);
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
        await AddPasskeyAsync(web, authenticator, "a@example.com");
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
        await AddPasskeyAsync(web, authenticator, "a@example.com");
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
        await AddPasskeyAsync(web, authenticator, "a@example.com");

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
        var userId = (await AddPasskeyAsync(web, authenticator, "a@example.com")).UserId;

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
        await AddPasskeyAsync(web, authenticator, "a@example.com");

        (await SignInAsync(web, authenticator)).EnsureSuccessStatusCode();
        var second = await SignInAsync(web, authenticator);

        second.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task SignIn_LockedUser_IsRefused()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        var userId = (await AddPasskeyAsync(web, authenticator, "a@example.com")).UserId;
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

    // ── An RS256 key, as Windows Hello makes ─────────────────────────────────

    /// <summary>The <c>alg</c> (label 3) of a stored COSE key.</summary>
    private static int CoseAlgorithmOf(PasskeyCredential credential)
    {
        var reader = new CborReader(System.Buffers.Text.Base64Url.DecodeFromChars(credential.PublicKey));
        var entries = reader.ReadStartMap();
        for (var i = 0; i < entries; i++)
        {
            if (reader.ReadInt32() == 3)
                return reader.ReadInt32();
            reader.SkipValue();
        }
        throw new InvalidDataException("The stored COSE key has no alg.");
    }

    [Fact]
    public async Task An_rs256_passkey_is_stored_with_its_rs256_key()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator(COSE.Algorithm.RS256);

        var user = await AddPasskeyAsync(web, authenticator, "a@example.com");

        using var scope = web.GetServiceScope();
        var credentials = scope.ServiceProvider.GetRequiredService<IAuthStackCredentialStore>();
        Assert.Equal(-257, CoseAlgorithmOf(Assert.Single(await credentials.GetForUserAsync(user.UserId))));
    }

    [Fact]
    public async Task An_rs256_passkey_signs_in_and_signs_in_again()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator(COSE.Algorithm.RS256);
        var user = await AddPasskeyAsync(web, authenticator, "a@example.com");

        // The counter rises, as it does for a key kept on one device: the second sign-in is checked
        // against the count the first one stored.
        authenticator.SignCount = 1;
        var first = await SignInAsync(web, authenticator);
        authenticator.SignCount = 2;
        var second = await SignInAsync(web, authenticator);

        first.EnsureSuccessStatusCode();
        second.EnsureSuccessStatusCode();
        Assert.Equal(user.UserId, SubjectOf((await ReadJsonAsync(second)).GetProperty("accessToken").GetString()!));
    }

    [Fact]
    public async Task An_rs256_signature_from_another_key_is_refused()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator(COSE.Algorithm.RS256);
        await AddPasskeyAsync(web, authenticator, "a@example.com");
        // The registered passkey's ID and user handle, signed with an RSA key that isn't the stored one.
        using var impostor = new TestAuthenticator(COSE.Algorithm.RS256)
        {
            CredentialId = authenticator.CredentialId,
            UserHandle = authenticator.UserHandle,
        };

        var response = await SignInAsync(web, impostor);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("passkey_invalid", (await ReadJsonAsync(response)).GetProperty("error").GetString());
    }

    // ── A Unicode host ───────────────────────────────────────────────────────

    private static readonly Dictionary<string, string?> UnicodeFrontend = new()
    {
        ["AuthStack:FrontendUrl"] = "http://bücher.localhost:5173",
    };

    [Theory]
    [InlineData("localhost", "localhost")]
    [InlineData("bücher.localhost", "xn--bcher-kva.localhost")]
    [InlineData("xn--bcher-kva.localhost", "xn--bcher-kva.localhost")]
    public async Task A_frontend_with_a_unicode_host_signs_in_with_the_relying_party_id_in_either_form(string rpId, string asciiRpId)
    {
        // A browser reports bücher.localhost as xn--bcher-kva.localhost, in the origin and the RP ID
        // whose hash the authenticator signs.
        var config = new Dictionary<string, string?>(UnicodeFrontend) { ["AuthStack:Providers:passkey:RelyingPartyId"] = rpId };
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true, includePasskeys: true, extraConfig: config);
        using var authenticator = new TestAuthenticator { Origin = "http://xn--bcher-kva.localhost:5173", RpId = asciiRpId };

        await AddPasskeyAsync(web, authenticator, "a@example.com");
        var begin = await ReadJsonAsync(await web.Client.PostAsync("/authstack/passkey/login/begin", null));
        var signedIn = await SignInAsync(web, authenticator);

        Assert.Equal(asciiRpId, begin.GetProperty("options").GetProperty("rpId").GetString());
        Assert.Equal(HttpStatusCode.OK, signedIn.StatusCode);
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

        var options = await RegisterOptionsAsync(web);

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

        var register = await RegisterOptionsAsync(web);
        var login = (await ReadJsonAsync(await web.Client.PostAsync("/authstack/passkey/login/begin", null))).GetProperty("options");

        Assert.False(register.TryGetProperty("extensions", out var registerExtensions) && registerExtensions.TryGetProperty("prf", out _));
        Assert.False(login.TryGetProperty("extensions", out var loginExtensions) && loginExtensions.TryGetProperty("prf", out _));
    }

    [Fact]
    public async Task RegisterAndSignIn_WithEnablePrf_VerifyWithPrfEnabledInTheResults()
    {
        await using var web = await CreatePrfAppAsync();
        using var authenticator = new TestAuthenticator { ClientExtensionResults = new { prf = new { enabled = true } } };

        await AddPasskeyAsync(web, authenticator, "a@example.com");
        authenticator.ClientExtensionResults = new { prf = new { } };
        var signedIn = await SignInAsync(web, authenticator);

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
        await AddPasskeyAsync(web, authenticator, "a@example.com");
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
