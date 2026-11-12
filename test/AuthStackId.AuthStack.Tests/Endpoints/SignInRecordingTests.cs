using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.InMemory;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>Every sign-in path records itself with <c>RecordSignInAsync</c>, never <c>SaveAsync</c>: a
/// whole-record save puts back a lock an admin set while the sign-in was in flight. The user store these
/// tests run on throws on <c>SaveAsync</c> (<see cref="NoSaveUserStore"/>), so a path that goes back to it
/// fails here with a 500, whichever store the app really uses.</summary>
public class SignInRecordingTests
{
    private const string RedirectUri = "https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/";

    private static Task<TestWebApp> CreateAsync(
        bool magicLink = false, bool passkeys = false, bool extension = false) =>
        TestWebApp.CreateAsync(
            includeMagicLink: magicLink,
            includePasskeys: passkeys,
            flows: extension ? AuthFlows.Web | AuthFlows.Extension : AuthFlows.Web,
            extraConfig: extension
                ? new Dictionary<string, string?> { ["AuthStack:ExtensionRedirectUris:0"] = RedirectUri }
                : null,
            services: s => s.AddSingleton<IAuthStackUserStore>(
                sp => new NoSaveUserStore(sp.GetRequiredService<InMemoryUserStore>())));

    private static NoSaveUserStore UsersOf(TestWebApp web) =>
        (NoSaveUserStore)web.GetServiceScope().ServiceProvider.GetRequiredService<IAuthStackUserStore>();

    private static async Task<AuthStackUser> SeedAsync(TestWebApp web, string email) =>
        await UsersOf(web).CreateAsync(new AuthStackUser
        {
            UserId = Guid.NewGuid().ToString("N"),
            Email = email,
            Name = "Seeded",
            CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
            LastLoginAt = "2020-01-01T00:00:00.0000000+00:00",
        });

    private static async Task<HttpResponseMessage> CallbackAsync(TestWebApp web) =>
        await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(web.CreateTestState())}",
            HttpCompletionOption.ResponseHeadersRead);

    private static async Task AssertSignedInAsync(AuthStackUser seeded, TestWebApp web)
    {
        var stored = await UsersOf(web).GetAsync(seeded.UserId);
        Assert.NotEqual("2020-01-01T00:00:00.0000000+00:00", stored!.LastLoginAt);
    }

    // ── OAuth ─────────────────────────────────────────────────────────────────

    [Fact]
    public async Task A_returning_user_signs_in_through_oauth_without_saving_the_whole_record()
    {
        await using var web = await CreateAsync();
        var seeded = await SeedAsync(web, "test@example.com");

        var callback = await CallbackAsync(web);

        var nonce = TestWebApp.NonceFrom(callback);
        Assert.Equal(HttpStatusCode.OK, (await web.ExchangeAsync(nonce)).StatusCode);
        await AssertSignedInAsync(seeded, web);
    }

    [Fact]
    public async Task A_registration_that_meets_an_account_made_meanwhile_signs_in_without_saving_the_whole_record()
    {
        await using var web = await CreateAsync();
        var callback = await CallbackAsync(web);
        var nonce = TestWebApp.NonceFrom(callback);
        Assert.Equal("registration_required", (await (await web.ExchangeAsync(nonce)).Content.ReadFromJsonAsync<System.Text.Json.JsonElement>())
            .GetProperty("status").GetString());
        // The address gains an account after the callback, made elsewhere.
        var seeded = await SeedAsync(web, "test@example.com");

        var register = await web.Client.PostAsJsonAsync("/authstack/register", new { state = nonce, name = "Test User" });

        Assert.Equal(HttpStatusCode.OK, register.StatusCode);
        await AssertSignedInAsync(seeded, web);
    }

    // ── A provider identity that changed ─────────────────────────────────────

    private static async Task<(TestWebApp Web, CapturingLoggerProvider Logs)> CreateWithLogsAsync()
    {
        var logs = new CapturingLoggerProvider("AuthStackId.AuthStack");
        return (await TestWebApp.CreateAsync(logs: logs), logs);
    }

    /// <summary>An account for the test provider's address whose recorded identity there is another
    /// provider account than the one the next sign-in brings.</summary>
    private static async Task SeedWithAnotherSubjectAsync(TestWebApp web)
    {
        using var scope = web.GetServiceScope();
        var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
        var now = DateTimeOffset.UtcNow.ToString("O");
        await users.CreateAsync(new AuthStackUser
        {
            UserId = Guid.NewGuid().ToString("N"),
            Email = "test@example.com",
            Name = "Seeded",
            CreatedAt = now,
            LastLoginAt = now,
            Identities = { ["test"] = new ProviderIdentity { Subject = "an-earlier-subject", FirstSeenAt = now, LastSeenAt = now } },
        });
    }

    private static void AssertIdentityChangeLogged(CapturingLoggerProvider logs) =>
        Assert.Contains(logs.Entries, e => e.Level == Microsoft.Extensions.Logging.LogLevel.Warning
                                           && e.Text.Contains("Provider identity changed"));

    [Fact]
    public async Task An_oauth_sign_in_with_another_provider_account_than_before_is_logged()
    {
        var (web, logs) = await CreateWithLogsAsync();
        await using var _ = web;
        await SeedWithAnotherSubjectAsync(web);

        var nonce = TestWebApp.NonceFrom(await CallbackAsync(web));

        Assert.Equal(HttpStatusCode.OK, (await web.ExchangeAsync(nonce)).StatusCode);
        AssertIdentityChangeLogged(logs);
    }

    [Fact]
    public async Task A_registration_that_meets_an_account_with_another_provider_account_is_logged()
    {
        var (web, logs) = await CreateWithLogsAsync();
        await using var _ = web;
        var nonce = TestWebApp.NonceFrom(await CallbackAsync(web));
        (await web.ExchangeAsync(nonce)).EnsureSuccessStatusCode();
        // The address gains an account after the callback, proved by another account at the provider.
        await SeedWithAnotherSubjectAsync(web);

        var register = await web.Client.PostAsJsonAsync("/authstack/register", new { state = nonce, name = "Test User" });

        Assert.Equal(HttpStatusCode.OK, register.StatusCode);
        AssertIdentityChangeLogged(logs);
    }

    // ── The extension flow ────────────────────────────────────────────────────

    private static string ChallengeOf(string verifier) =>
        Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static async Task<Uri> ExtensionSignInAsync(TestWebApp web)
    {
        var verifier = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var connect = await web.Client.GetAsync(
            $"/authstack/oauth/ext-connect?provider=test&state={Uri.EscapeDataString(ChallengeOf(verifier))}&redirect_uri={Uri.EscapeDataString(RedirectUri)}",
            HttpCompletionOption.ResponseHeadersRead);
        var state = System.Web.HttpUtility.ParseQueryString(connect.Headers.Location!.Query)["state"]!;
        var callback = await web.Client.GetAsync(
            $"/authstack/oauth/callback?code=any&state={Uri.EscapeDataString(state)}", HttpCompletionOption.ResponseHeadersRead);
        return callback.Headers.Location!;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_returning_user_signs_in_through_the_extension_flow_without_saving_the_whole_record(bool lostTheRaceToCreate)
    {
        await using var web = await CreateAsync(extension: true);
        var seeded = await SeedAsync(web, "test@example.com");
        // Lost the race: the lookup finds nobody, the create then finds the account another request made.
        if (lostTheRaceToCreate) UsersOf(web).HideNextLookup("test@example.com");

        var location = await ExtensionSignInAsync(web);

        Assert.Null(System.Web.HttpUtility.ParseQueryString(location.Query)["error"]);
        Assert.False(string.IsNullOrEmpty(System.Web.HttpUtility.ParseQueryString(location.Query)["nonce"]));
        // The identity is what this path records. After a lost race the account was only just made, so its
        // last login is already current and there is nothing for it to move.
        Assert.True((await UsersOf(web).GetAsync(seeded.UserId))!.Identities.ContainsKey("test"));
    }

    // ── Magic link ────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_returning_user_signs_in_by_magic_link_without_saving_the_whole_record(bool lostTheRaceToCreate)
    {
        await using var web = await CreateAsync(magicLink: true);
        var seeded = await SeedAsync(web, "test@example.com");
        (await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "test@example.com" })).EnsureSuccessStatusCode();
        var token = TestWebApp.TokenFrom(web.EmailSender!.Sent[0].Html);
        if (lostTheRaceToCreate) UsersOf(web).HideNextLookup("test@example.com");

        var verify = await web.Client.PostAsJsonAsync("/authstack/magic-link/verify", new { token });

        Assert.Equal(HttpStatusCode.OK, verify.StatusCode);
        await AssertSignedInAsync(seeded, web);
    }

    // ── Passkeys ──────────────────────────────────────────────────────────────

    [Fact]
    public async Task A_passkey_sign_in_does_not_save_the_whole_record()
    {
        await using var web = await CreateAsync(magicLink: true, passkeys: true);
        using var authenticator = new TestAuthenticator();
        (await PasskeyEndpointsTests.RegisterByCodeAsync(web, authenticator, "a@example.com")).EnsureSuccessStatusCode();
        var seeded = (await UsersOf(web).GetByEmailAsync("a@example.com"))!;
        seeded.LastLoginAt = "2020-01-01T00:00:00.0000000+00:00";
        await UsersOf(web).RecordSignInAsync(seeded);

        var response = await PasskeyEndpointsTests.SignInAsync(web, authenticator);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await AssertSignedInAsync(seeded, web);
    }

    [Fact]
    public async Task Adding_a_passkey_by_email_code_to_an_existing_account_does_not_save_the_whole_record()
    {
        await using var web = await CreateAsync(magicLink: true, passkeys: true);
        using var authenticator = new TestAuthenticator();
        var seeded = await SeedAsync(web, "known@example.com");

        var response = await PasskeyEndpointsTests.RegisterByCodeAsync(web, authenticator, "known@example.com");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await AssertSignedInAsync(seeded, web);
    }
}
