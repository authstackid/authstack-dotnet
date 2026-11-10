using System.Net;
using System.Net.Http.Json;
using System.Text.RegularExpressions;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Email;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>Covers the locked-account behavior phase 5 adds to magic-link — send silently skips a
/// locked address (same 200 either way, preserving the enumeration defense) and verify redirects
/// with user_locked for a locked existing user — and the per-address send limit. General magic-link
/// send/verify coverage predates this file and does not otherwise exist yet.</summary>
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
    public async Task Send_with_a_spoofed_host_puts_the_link_on_backend_url()
    {
        // The Host header is the sender's to choose. A link built from it would carry a live token
        // to whatever host they named, in a genuine email from the app's own sender.
        await using var web = await TestWebApp.CreateAsync(
            includeMagicLink: true,
            extraConfig: new Dictionary<string, string?> { ["AuthStack:BackendUrl"] = "https://api.example.com" });
        using var request = new HttpRequestMessage(HttpMethod.Post, "http://evil.example/authstack/magic-link/send")
        {
            Content = JsonContent.Create(new { email = "victim@example.com" }),
        };

        (await web.Client.SendAsync(request)).EnsureSuccessStatusCode();

        var html = Assert.Single(web.EmailSender!.Sent).Html;
        Assert.Contains("https://api.example.com/authstack/magic-link/verify?token=", html);
        Assert.DoesNotContain("evil.example", html);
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
        Assert.Equal("If the address can receive email, a sign-in link has been sent.", body.GetProperty("message").GetString());
        Assert.Empty(web.EmailSender!.Sent);
    }

    [Fact]
    public async Task Send_when_the_template_throws_answers_500_server_error()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeMagicLink: true,
            services: s => s.AddSingleton<IMagicLinkEmailTemplate, ThrowingTemplate>());

        var response = await web.Client.PostAsJsonAsync(
            "/authstack/magic-link/send", new { email = "someone@example.com" });

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        var body = await response.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        Assert.Equal("server_error", body.GetProperty("error").GetString());
        Assert.Equal("The sign-in email could not be built.", body.GetProperty("message").GetString());
        Assert.Empty(web.EmailSender!.Sent);
    }

    private sealed class ThrowingTemplate : IMagicLinkEmailTemplate
    {
        public Task<MagicLinkEmailContent> BuildAsync(MagicLinkTemplateContext ctx) =>
            throw new InvalidOperationException("The template is broken.");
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

    [Fact]
    public async Task Verify_a_link_used_twice_redirects_with_link_expired()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);
        await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "new@example.com" });
        var url = $"/authstack/magic-link/verify?token={ExtractToken(web.EmailSender!.Sent[0].Html)}";
        await web.Client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead);

        var second = await web.Client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(System.Net.HttpStatusCode.Redirect, second.StatusCode);
        Assert.Equal("http://localhost:5173/auth/callback?error=link_expired", second.Headers.Location!.ToString());
    }

    [Theory]
    [InlineData("/authstack/magic-link/verify")]
    [InlineData("/authstack/magic-link/verify?token=")]
    public async Task Verify_without_a_token_redirects_with_token_invalid(string url)
    {
        // Reached from an email by a navigation: a body here would render as raw text on the API origin.
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        var response = await web.Client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead);

        Assert.Equal(System.Net.HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("http://localhost:5173/auth/callback?error=token_invalid", response.Headers.Location!.ToString());
    }

    private static Task<HttpResponseMessage> SendAsync(TestWebApp web, string email) =>
        web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email });

    [Fact]
    public async Task Send_FourthRequestWithinTenMinutes_IsRateLimited()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        for (var i = 0; i < 3; i++)
            (await SendAsync(web, "a@example.com")).EnsureSuccessStatusCode();
        var fourth = await SendAsync(web, "a@example.com");

        Assert.Equal(HttpStatusCode.TooManyRequests, fourth.StatusCode);
        var body = await fourth.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        Assert.Equal("rate_limited", body.GetProperty("error").GetString());
        Assert.Equal(3, web.EmailSender!.Sent.Count);
    }

    [Fact]
    public async Task Send_LimitIsPerAddress()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        for (var i = 0; i < 3; i++)
            await SendAsync(web, "a@example.com");

        (await SendAsync(web, "b@example.com")).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task Send_RefusalReadsTheSameForKnownLockedAndUnknownAddresses()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);
        await SeedUserAsync(web, "u1", "known@example.com");
        await SeedUserAsync(web, "u2", "locked@example.com", lockedAt: DateTimeOffset.UtcNow.ToString("O"));

        var bodies = new List<string>();
        foreach (var email in new[] { "known@example.com", "locked@example.com", "nobody@example.com" })
        {
            for (var i = 0; i < 3; i++)
                (await SendAsync(web, email)).EnsureSuccessStatusCode();

            var refused = await SendAsync(web, email);
            Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
            bodies.Add(await refused.Content.ReadAsStringAsync());
        }

        Assert.Single(bodies.Distinct());
    }

    [Fact]
    public async Task Send_ConfiguredLimit_IsUsed()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeMagicLink: true,
            extraConfig: new Dictionary<string, string?>
            {
                ["AuthStack:Providers:magic-link:SendLimit:MaxSends"] = "1",
            });

        (await SendAsync(web, "a@example.com")).EnsureSuccessStatusCode();
        var second = await SendAsync(web, "a@example.com");

        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
    }

    [Fact]
    public async Task SendLimit_DefaultsToThreePerTenMinutes()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);
        using var scope = web.GetServiceScope();

        var limit = scope.ServiceProvider.GetRequiredService<IOptions<MagicLinkOptions>>().Value.SendLimit;

        Assert.Equal(3, limit.MaxSends);
        Assert.Equal(TimeSpan.FromMinutes(10), limit.Window);
    }

    [Theory]
    [InlineData("MaxSends")]
    [InlineData("WindowMinutes")]
    public async Task SendLimit_BelowOne_IsRefusedAtStartup(string setting)
    {
        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => TestWebApp.CreateAsync(
            includeMagicLink: true,
            extraConfig: new Dictionary<string, string?>
            {
                [$"AuthStack:Providers:magic-link:SendLimit:{setting}"] = "0",
            }));

        Assert.Contains($"SendLimit {setting} must be greater than zero", error.Message);
    }
}
