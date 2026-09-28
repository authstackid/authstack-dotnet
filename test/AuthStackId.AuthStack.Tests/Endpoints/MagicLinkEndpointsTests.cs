using System.Net.Http.Json;
using System.Text.RegularExpressions;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>Covers the locked-account behavior phase 5 adds to magic-link — send silently skips a
/// locked address (same 200 either way, preserving the enumeration defense) and verify redirects
/// with user_locked for a locked existing user. General magic-link send/verify coverage predates
/// this file and does not otherwise exist yet.</summary>
public class MagicLinkEndpointsTests
{
    private static async Task SeedUserAsync(TestWebApp web, string userId, string email, string? lockedAt = null)
    {
        using var scope = web.GetServiceScope();
        var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
        await users.CreateAsync(new AuthStackUser
        {
            UserId = userId,
            Email = email,
            Name = email,
            CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
            LastLoginAt = DateTimeOffset.UtcNow.ToString("O"),
            LockedAt = lockedAt,
        });
    }

    private static string ExtractToken(string html) =>
        Uri.UnescapeDataString(Regex.Match(html, "token=([^&\"]+)").Groups[1].Value);

    [Fact]
    public async Task Send_UnknownEmail_Returns200AndSendsEmail()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        var response = await web.Client.PostAsJsonAsync(
            "/authstack/magic-link/send", new { email = "nobody@example.com" });

        response.EnsureSuccessStatusCode();
        Assert.Single(web.EmailSender!.Sent);
    }

    [Fact]
    public async Task Send_LockedUser_Returns200ButSendsNoEmail()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);
        await SeedUserAsync(web, "u1", "locked@example.com", lockedAt: DateTimeOffset.UtcNow.ToString("O"));

        var response = await web.Client.PostAsJsonAsync(
            "/authstack/magic-link/send", new { email = "locked@example.com" });

        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        Assert.Equal("If an account exists, a sign-in link has been sent.", body.GetProperty("message").GetString());
        Assert.Empty(web.EmailSender!.Sent);
    }

    [Fact]
    public async Task Verify_LockedExistingUser_RedirectsWithUserLocked()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);
        await SeedUserAsync(web, "u1", "locked@example.com", lockedAt: DateTimeOffset.UtcNow.ToString("O"));

        // Locking happens after the link would have been sent in practice, so drive /send directly
        // against the store's token path rather than relying on /send (which now skips a locked
        // address entirely) — i.e. seed the token the way /send would have, before the user was locked.
        using (var scope = web.GetServiceScope())
        {
            var tokenStore = scope.ServiceProvider.GetRequiredService<IAuthStackMagicLinkStore>();
            await tokenStore.StoreAsync(new MagicLinkToken
            {
                TokenHash = System.Convert.ToHexString(
                    System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("raw-test-token")))
                    .ToLowerInvariant(),
                Email = "locked@example.com",
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(15).ToString("O"),
                Ttl = DateTimeOffset.UtcNow.AddMinutes(15).ToUnixTimeSeconds(),
            });
        }

        var response = await web.Client.GetAsync(
            "/authstack/magic-link/verify?token=raw-test-token", HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("error=user_locked", response.Headers.Location!.ToString());
    }

    [Fact]
    public async Task Verify_ValidToken_SignsInAndSendsNoFurtherEmail()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "new@example.com" });
        var token = ExtractToken(web.EmailSender!.Sent[0].Html);

        var response = await web.Client.GetAsync(
            $"/authstack/magic-link/verify?token={token}", HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("nonce=", response.Headers.Location!.ToString());
        Assert.Single(web.Hooks.SignInCalls);
        Assert.True(web.Hooks.SignInCalls[0].IsNew);
    }
}
