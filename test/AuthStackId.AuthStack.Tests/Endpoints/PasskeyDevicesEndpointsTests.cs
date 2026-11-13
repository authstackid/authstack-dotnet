using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;
using static AuthStackId.AuthStack.Tests.Endpoints.PasskeyEndpointsTests;
using Base64Url = System.Buffers.Text.Base64Url;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>Listing, renaming and removing passkeys, and what removing one does to the sessions it
/// signed in.</summary>
public class PasskeyDevicesEndpointsTests
{
    private const string Devices = "/authstack/passkey/devices";

    private static string IdOf(TestAuthenticator authenticator) => Base64Url.EncodeToString(authenticator.CredentialId);

    // A user from another sign-in method (so no passkey yet), signed in with a bearer token.
    private static async Task<AuthStackUser> SignedInUserAsync(TestWebApp web, string email = "oauth@example.com")
    {
        var seeded = await SeedUserAsync(web, email);
        web.UseBearerToken(await web.IssueAdminTokenAsync(seeded.UserId, seeded.Email, seeded.Name));
        return seeded;
    }

    // A fresh token for a user already seeded.
    private static async Task SignInAs(TestWebApp web, AuthStackUser user) =>
        web.UseBearerToken(await web.IssueAdminTokenAsync(user.UserId, user.Email, user.Name));

    private static async Task AddPasskeyAsync(TestWebApp web, TestAuthenticator authenticator) =>
        (await RegisterAsync(web, authenticator, new { })).EnsureSuccessStatusCode();

    private static Task<HttpResponseMessage> RenameAsync(TestWebApp web, string credentialId, string? name) =>
        web.Client.PatchAsJsonAsync($"{Devices}/{credentialId}", new { name });

    private static async Task<JsonElement[]> ListAsync(TestWebApp web) =>
        (await ReadJsonAsync(await web.Client.GetAsync(Devices))).GetProperty("devices").EnumerateArray().ToArray();

    private static async Task<AuthStackSession?> SessionAsync(TestWebApp web, string? sessionId)
    {
        using var scope = web.GetServiceScope();
        return await scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>().GetAsync(sessionId!);
    }

    // ── List ─────────────────────────────────────────────────────────────────

    [Fact]
    public async Task List_ReturnsTheUsersPasskeysOldestFirst_WithoutKeyMaterial()
    {
        await using var web = await CreateAppAsync();
        using var first = new TestAuthenticator();
        using var second = new TestAuthenticator();
        using var stranger = new TestAuthenticator();
        var user = await SignedInUserAsync(web);
        await AddPasskeyAsync(web, first);
        await AddPasskeyAsync(web, second);
        await SignedInUserAsync(web, "other@example.com");
        await AddPasskeyAsync(web, stranger);
        await SignInAs(web, user);

        var devices = await ListAsync(web);

        Assert.Equal([IdOf(first), IdOf(second)], devices.Select(d => d.GetProperty("credentialId").GetString()));
        Assert.Equal(
            ["createdAt", "credentialId", "lastUsedAt", "name"],
            devices[0].EnumerateObject().Select(p => p.Name).Order());
        Assert.Equal("", devices[0].GetProperty("name").GetString());
    }

    [Fact]
    public async Task List_WithNoPasskeys_IsEmpty()
    {
        await using var web = await CreateAppAsync();
        await SignedInUserAsync(web);

        Assert.Empty(await ListAsync(web));
    }

    [Fact]
    public async Task List_ReportsTheUserHandleThePasskeysWereRegisteredWith()
    {
        await using var web = await CreateAppAsync();
        using var first = new TestAuthenticator();
        using var second = new TestAuthenticator();
        await SignedInUserAsync(web);
        await AddPasskeyAsync(web, first);
        await AddPasskeyAsync(web, second);

        var list = await ReadJsonAsync(await web.Client.GetAsync(Devices));

        // What each authenticator stored from register/begin's user.id, in the base64url the browser's signal takes.
        Assert.Equal(first.UserHandle, second.UserHandle);
        Assert.Equal(Base64Url.EncodeToString(first.UserHandle!), list.GetProperty("userId").GetString());
    }

    [Fact]
    public async Task List_ReportsTheRelyingPartyIdAndHandleRegistrationSends_EvenWithNoPasskeys()
    {
        await using var web = await CreateAppAsync();
        await SignedInUserAsync(web);
        var begin = (await ReadJsonAsync(await web.Client.PostAsJsonAsync("/authstack/passkey/register/begin", new { })))
            .GetProperty("options");

        var list = await ReadJsonAsync(await web.Client.GetAsync(Devices));

        Assert.Empty(list.GetProperty("devices").EnumerateArray());
        Assert.Equal(begin.GetProperty("user").GetProperty("id").GetString(), list.GetProperty("userId").GetString());
        Assert.Equal(begin.GetProperty("rp").GetProperty("id").GetString(), list.GetProperty("rpId").GetString());
        Assert.NotEmpty(list.GetProperty("rpId").GetString()!);
    }

    [Fact]
    public async Task Devices_WithoutASession_AreRefused()
    {
        await using var web = await CreateAppAsync();

        var list = await web.Client.GetAsync(Devices);
        var rename = await RenameAsync(web, "any", "Laptop");
        var remove = await web.Client.DeleteAsync($"{Devices}/any");

        foreach (var response in new[] { list, rename, remove })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal("sign_in_required", (await ReadJsonAsync(response)).GetProperty("error").GetString());
        }
    }

    [Fact]
    public async Task Devices_LockedUser_IsRefused()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        var user = await SignedInUserAsync(web);
        await AddPasskeyAsync(web, authenticator);
        using (var scope = web.GetServiceScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
            user.LockedAt = DateTimeOffset.UtcNow.ToString("O");
            await users.SaveAsync(user);
        }

        Assert.Equal(HttpStatusCode.Forbidden, (await web.Client.GetAsync(Devices)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await RenameAsync(web, IdOf(authenticator), "Laptop")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await web.Client.DeleteAsync($"{Devices}/{IdOf(authenticator)}")).StatusCode);
    }

    // ── Rename ───────────────────────────────────────────────────────────────

    [Fact]
    public async Task Rename_SetsTheNameAndTrimsIt()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        await SignedInUserAsync(web);
        await AddPasskeyAsync(web, authenticator);

        var response = await RenameAsync(web, IdOf(authenticator), "  Work laptop  ");

        response.EnsureSuccessStatusCode();
        Assert.Equal("Work laptop", (await ReadJsonAsync(response)).GetProperty("name").GetString());
        Assert.Equal("Work laptop", Assert.Single(await ListAsync(web)).GetProperty("name").GetString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("line\nbreak")]
    public async Task Rename_BlankOrControlCharacters_IsRefused(string? name)
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        await SignedInUserAsync(web);
        await AddPasskeyAsync(web, authenticator);

        var response = await RenameAsync(web, IdOf(authenticator), name);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_name", (await ReadJsonAsync(response)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task Rename_LongestAllowedName_Works_OneMoreIsRefused()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        await SignedInUserAsync(web);
        await AddPasskeyAsync(web, authenticator);

        var longest = await RenameAsync(web, IdOf(authenticator), new string('a', 64));
        var tooLong = await RenameAsync(web, IdOf(authenticator), new string('a', 65));

        longest.EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.BadRequest, tooLong.StatusCode);
    }

    [Fact]
    public async Task Rename_AnotherUsersPasskey_IsNotFoundAndUnchanged()
    {
        await using var web = await CreateAppAsync();
        using var theirs = new TestAuthenticator();
        var owner = await SignedInUserAsync(web, "owner@example.com");
        await AddPasskeyAsync(web, theirs);
        await RenameAsync(web, IdOf(theirs), "Owner's laptop");

        await SignedInUserAsync(web, "intruder@example.com");
        var response = await RenameAsync(web, IdOf(theirs), "Hijacked");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("passkey_not_found", (await ReadJsonAsync(response)).GetProperty("error").GetString());
        await SignInAs(web, owner);
        Assert.Equal("Owner's laptop", Assert.Single(await ListAsync(web)).GetProperty("name").GetString());
    }

    [Fact]
    public async Task Rename_UnknownPasskey_IsNotFound()
    {
        await using var web = await CreateAppAsync();
        await SignedInUserAsync(web);

        Assert.Equal(HttpStatusCode.NotFound, (await RenameAsync(web, "nope", "Laptop")).StatusCode);
    }

    // ── Remove ───────────────────────────────────────────────────────────────

    [Fact]
    public async Task Remove_DeletesThePasskey_SoItCanNoLongerSignIn()
    {
        await using var web = await CreateAppAsync();
        using var removed = new TestAuthenticator();
        using var kept = new TestAuthenticator();
        await SignedInUserAsync(web);
        await AddPasskeyAsync(web, removed);
        await AddPasskeyAsync(web, kept);

        var response = await web.Client.DeleteAsync($"{Devices}/{IdOf(removed)}");

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal([IdOf(kept)], (await ListAsync(web)).Select(d => d.GetProperty("credentialId").GetString()));
        var refused = await SignInAsync(web, removed);
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.Equal("passkey_unknown", (await ReadJsonAsync(refused)).GetProperty("error").GetString());
        (await SignInAsync(web, kept)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task Remove_AnotherUsersPasskey_IsNotFoundAndStillSignsIn()
    {
        await using var web = await CreateAppAsync();
        using var theirs = new TestAuthenticator();
        await SignedInUserAsync(web, "owner@example.com");
        await AddPasskeyAsync(web, theirs);

        await SignedInUserAsync(web, "intruder@example.com");
        var response = await web.Client.DeleteAsync($"{Devices}/{IdOf(theirs)}");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        web.UseBearerToken(null);
        (await SignInAsync(web, theirs)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task Remove_AlreadyRemoved_IsNotFound()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        await SignedInUserAsync(web);
        await AddPasskeyAsync(web, authenticator);
        await web.Client.DeleteAsync($"{Devices}/{IdOf(authenticator)}");

        var again = await web.Client.DeleteAsync($"{Devices}/{IdOf(authenticator)}");

        Assert.Equal(HttpStatusCode.NotFound, again.StatusCode);
    }

    [Fact]
    public async Task Remove_IsRecordedInTheUsersAuditHistory()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        var user = await SignedInUserAsync(web);
        await AddPasskeyAsync(web, authenticator);

        await web.Client.DeleteAsync($"{Devices}/{IdOf(authenticator)}");

        using var scope = web.GetServiceScope();
        var entry = Assert.Single(await scope.ServiceProvider.GetRequiredService<IAuthStackAuditStore>().GetForUserAsync(user.UserId));
        Assert.Equal("passkey_removed", entry.Action);
        Assert.Equal(IdOf(authenticator), entry.Detail);
    }

    // ── Sessions ─────────────────────────────────────────────────────────────

    [Fact]
    public async Task PasskeySessions_RecordTheirPasskey_AlsoAfterRotation()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        await SignedInUserAsync(web);
        await AddPasskeyAsync(web, authenticator);

        (await SignInAsync(web, authenticator)).EnsureSuccessStatusCode();
        var signedIn = web.GetRefreshToken();
        (await web.Client.PostAsync("/authstack/refresh", null)).EnsureSuccessStatusCode();
        var rotated = web.GetRefreshToken();

        Assert.NotEqual(signedIn, rotated);
        Assert.Equal(IdOf(authenticator), (await SessionAsync(web, signedIn))!.CredentialId);
        Assert.Equal(IdOf(authenticator), (await SessionAsync(web, rotated))!.CredentialId);
    }

    [Fact]
    public async Task SignUpByCode_RecordsThePasskeyOnItsSession()
    {
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();

        (await RegisterByCodeAsync(web, authenticator, "new@example.com")).EnsureSuccessStatusCode();

        Assert.Equal(IdOf(authenticator), (await SessionAsync(web, web.GetRefreshToken()))!.CredentialId);
    }

    [Fact]
    public async Task SessionsOfOtherMethods_RecordNoPasskey()
    {
        await using var web = await CreateAppAsync();
        using var scope = web.GetServiceScope();
        var sessions = scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>();

        await sessions.CreateAsync("user-1", "google-session", "google", DateTimeOffset.UtcNow.ToString("O"));

        Assert.Null((await sessions.GetAsync("google-session"))!.CredentialId);
    }

    [Fact]
    public async Task Remove_EndsItsSessions_AlsoAfterRotation_AndNoOthers()
    {
        await using var web = await CreateAppAsync();
        using var removed = new TestAuthenticator();
        using var kept = new TestAuthenticator();
        var user = await SignedInUserAsync(web);
        await AddPasskeyAsync(web, removed);
        await AddPasskeyAsync(web, kept);

        // The removed passkey signed a session in, and that session has rotated once.
        (await SignInAsync(web, removed)).EnsureSuccessStatusCode();
        var removedSignedIn = web.GetRefreshToken()!;
        (await web.Client.PostAsync("/authstack/refresh", null)).EnsureSuccessStatusCode();
        var removedRotated = web.GetRefreshToken()!;
        // The other passkey's session, and one from another method, belong to the same user.
        (await SignInAsync(web, kept)).EnsureSuccessStatusCode();
        var keptSession = web.GetRefreshToken()!;
        using (var scope = web.GetServiceScope())
            await scope.ServiceProvider.GetRequiredService<IAuthStackSessionStore>()
                .CreateAsync(user.UserId, "google-session", "google", DateTimeOffset.UtcNow.ToString("O"));

        Assert.Equal(HttpStatusCode.NoContent, (await web.Client.DeleteAsync($"{Devices}/{IdOf(removed)}")).StatusCode);

        // The live session, and the tombstone of the one it replaced, are both gone. Replaying the
        // tombstone is a plain 401, not the theft response that signs the user out everywhere.
        web.SetRefreshToken(removedRotated);
        Assert.Equal(HttpStatusCode.Unauthorized, (await web.Client.PostAsync("/authstack/refresh", null)).StatusCode);
        web.SetRefreshToken(removedSignedIn);
        Assert.Equal(HttpStatusCode.Unauthorized, (await web.Client.PostAsync("/authstack/refresh", null)).StatusCode);
        web.SetRefreshToken(keptSession);
        (await web.Client.PostAsync("/authstack/refresh", null)).EnsureSuccessStatusCode();
        Assert.NotNull(await SessionAsync(web, "google-session"));
    }

    [Fact]
    public async Task Refresh_SessionWhosePasskeyIsGone_IsRefused()
    {
        // What a sign-in or refresh that was in flight while the passkey was removed leaves behind:
        // a session recording a passkey that no longer exists.
        await using var web = await CreateAppAsync();
        using var authenticator = new TestAuthenticator();
        await SignedInUserAsync(web);
        await AddPasskeyAsync(web, authenticator);
        (await SignInAsync(web, authenticator)).EnsureSuccessStatusCode();
        var session = web.GetRefreshToken();
        using (var scope = web.GetServiceScope())
            await scope.ServiceProvider.GetRequiredService<IAuthStackCredentialStore>().DeleteAsync(IdOf(authenticator));

        var refresh = await web.Client.PostAsync("/authstack/refresh", null);

        Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);
        Assert.Equal("session_revoked",
            (await refresh.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        Assert.Null(await SessionAsync(web, session));
    }
}
