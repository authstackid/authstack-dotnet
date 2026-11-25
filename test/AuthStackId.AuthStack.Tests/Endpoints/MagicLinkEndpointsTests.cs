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
/// locked address (same 200 either way, preserving the enumeration defense) and verify answers
/// 403 user_locked for a locked existing user — the per-address send limit, and where the link and
/// its token go: the link opens the frontend with the token in the URL fragment, and the page posts
/// the token to verify, so no request log holds it.</summary>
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

    private static string ExtractToken(string html) => TestWebApp.TokenFrom(html);

    private static Task<HttpResponseMessage> VerifyAsync(TestWebApp web, string? token) =>
        web.Client.PostAsJsonAsync("/authstack/magic-link/verify", new { token });

    private static async Task<string?> ErrorCodeAsync(HttpResponseMessage response) =>
        (await response.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>()).GetProperty("error").GetString();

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
    public async Task Send_with_a_spoofed_host_puts_the_link_on_the_configured_frontend()
    {
        // The Host header is the sender's to choose. A link built from it would carry a live token
        // to whatever host they named, in a genuine email from the app's own sender.
        await using var web = await TestWebApp.CreateAsync(
            includeMagicLink: true,
            extraConfig: new Dictionary<string, string?> { ["AuthStack:FrontendUrl"] = "https://app.example.com" });
        using var request = new HttpRequestMessage(HttpMethod.Post, "http://evil.example/authstack/magic-link/send")
        {
            Content = JsonContent.Create(new { email = "victim@example.com" }),
        };

        (await web.Client.SendAsync(request)).EnsureSuccessStatusCode();

        var html = Assert.Single(web.EmailSender!.Sent).Html;
        Assert.Contains("https://app.example.com/auth/callback#token=", html);
        Assert.DoesNotContain("evil.example", html);
    }

    [Fact]
    public async Task Send_without_a_frontend_url_puts_the_link_on_backend_url()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeMagicLink: true,
            extraConfig: new Dictionary<string, string?>
            {
                ["AuthStack:FrontendUrl"] = "",
                ["AuthStack:BackendUrl"] = "https://api.example.com",
            });

        (await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "a@example.com" })).EnsureSuccessStatusCode();

        Assert.Contains("https://api.example.com/auth/callback#token=", Assert.Single(web.EmailSender!.Sent).Html);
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
    public async Task Verify_LockedExistingUser_AnswersUserLocked()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);
        await SeedUserAsync(web, "u1", "locked@example.com", lockedAt: DateTimeOffset.UtcNow.ToString("O"));

        // Locking happens after the link would have been sent in practice, so drive /send directly
        // against the store's token path rather than relying on /send (which sends a locked address
        // no link) — i.e. seed the token the way /send would have, before the user was locked.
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

        var response = await VerifyAsync(web, "raw-test-token");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("user_locked", await ErrorCodeAsync(response));
        Assert.Null(web.GetRefreshToken());
    }

    [Fact]
    public async Task Verify_ValidToken_SignsInAndSendsNoFurtherEmail()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "new@example.com" });
        var token = ExtractToken(web.EmailSender!.Sent[0].Html);

        var response = await VerifyAsync(web, token);

        // Answers as /exchange does for a completed sign-in: no nonce to redeem afterwards.
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        Assert.Equal("ok", body.GetProperty("status").GetString());
        Assert.False(string.IsNullOrEmpty(body.GetProperty("accessToken").GetString()));
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.NotNull(web.GetRefreshToken());
        (await web.Client.PostAsync("/authstack/refresh", null)).EnsureSuccessStatusCode();
        Assert.Single(web.EmailSender.Sent);
        Assert.Single(web.Hooks.SignInCalls);
        Assert.True(web.Hooks.SignInCalls[0].IsNew);
    }

    [Fact]
    public async Task Verify_a_link_used_twice_answers_link_expired()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);
        await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "new@example.com" });
        var token = ExtractToken(web.EmailSender!.Sent[0].Html);
        (await VerifyAsync(web, token)).EnsureSuccessStatusCode();

        var second = await VerifyAsync(web, token);

        Assert.Equal(HttpStatusCode.NotFound, second.StatusCode);
        Assert.Equal("link_expired", await ErrorCodeAsync(second));
    }

    [Fact]
    public async Task Verify_an_unknown_token_answers_link_expired()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        var response = await VerifyAsync(web, "never-sent");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("link_expired", await ErrorCodeAsync(response));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Verify_without_a_token_answers_validation_error(string? token)
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        var response = await VerifyAsync(web, token);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("validation_error", await ErrorCodeAsync(response));
    }

    [Fact]
    public async Task Verify_is_not_offered_to_a_GET_so_a_token_never_travels_in_a_query_string()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        var response = await web.Client.GetAsync("/authstack/magic-link/verify?token=anything");

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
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

    [Theory]
    [InlineData("x <victim@example.com>")]
    [InlineData("\"x\" <victim@example.com>")]
    [InlineData("<victim@example.com>")]
    [InlineData("victim@example.com (note)")]
    public async Task Send_refuses_an_address_with_a_display_name_and_sends_nothing(string address)
    {
        // MailAddress reads these as the address inside, and a mail server would deliver to it. Kept
        // whole as the identity, each spelling would be another user and another send-limit key.
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        var response = await SendAsync(web, address);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_email", await ErrorCodeAsync(response));
        Assert.Empty(web.EmailSender!.Sent);
    }

    [Fact]
    public async Task Send_with_display_names_does_not_get_past_the_limit_of_the_address()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        for (var i = 0; i < 6; i++)
            await SendAsync(web, $"name{i} <victim@example.com>");
        for (var i = 0; i < 3; i++)
            (await SendAsync(web, "victim@example.com")).EnsureSuccessStatusCode();

        // Only the three plain sends were counted and sent, and the fourth is over the limit.
        Assert.Equal(3, web.EmailSender!.Sent.Count);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await SendAsync(web, "victim@example.com")).StatusCode);
    }

    [Fact]
    public async Task Send_refuses_a_domain_that_ends_in_a_dot()
    {
        // The root spelling of the same domain: the same inbox, as another identity and send-limit key.
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        var response = await SendAsync(web, "victim@example.com.");

        Assert.Equal("invalid_email", await ErrorCodeAsync(response));
        Assert.Empty(web.EmailSender!.Sent);
    }

    [Fact]
    public async Task Send_takes_an_address_of_exactly_254_characters()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);
        var longest = new string('a', 64) + "@" + new string('b', 63) + "." + new string('b', 63) + "." + new string('b', 61);
        Assert.Equal(254, longest.Length);

        (await SendAsync(web, longest)).EnsureSuccessStatusCode();

        Assert.Equal(longest, Assert.Single(web.EmailSender!.Sent).To);
    }

    [Fact]
    public async Task Send_refuses_an_address_longer_than_254_characters()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);
        var tooLong = new string('a', 64) + "@" + string.Join('.', Enumerable.Repeat(new string('b', 60), 4)) + ".com";
        Assert.True(tooLong.Length > 254);

        var response = await SendAsync(web, tooLong);

        Assert.Equal("invalid_email", await ErrorCodeAsync(response));
        Assert.Empty(web.EmailSender!.Sent);
    }

    [Fact]
    public async Task Send_still_takes_a_plain_address_in_any_case_with_spaces_around_it()
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);

        (await SendAsync(web, "  Victim@Example.COM ")).EnsureSuccessStatusCode();

        Assert.Equal("victim@example.com", Assert.Single(web.EmailSender!.Sent).To);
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UseSsl_OnTheSmtpSender_IsRefusedAtStartup(bool useStartTls)
    {
        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => TestWebApp.CreateAsync(
            includeMagicLink: true,
            extraConfig: new Dictionary<string, string?>
            {
                ["AuthStack:Providers:magic-link:Sender:UseSsl"]      = "true",
                ["AuthStack:Providers:magic-link:Sender:UseStartTls"] = useStartTls ? "true" : "false",
            }));

        Assert.Contains("Sender UseSsl (implicit SSL, port 465) is not supported", error.Message);
    }

    [Fact]
    public async Task UseSsl_OnTheSesSender_Starts()
    {
        await using var web = await TestWebApp.CreateAsync(
            includeMagicLink: true,
            extraConfig: new Dictionary<string, string?>
            {
                ["AuthStack:Providers:magic-link:Sender:Type"]   = "ses",
                ["AuthStack:Providers:magic-link:Sender:Region"] = "us-east-1",
                ["AuthStack:Providers:magic-link:Sender:UseSsl"] = "true",
            });

        var response = await web.Client.PostAsJsonAsync("/authstack/magic-link/send", new { email = "someone@example.com" });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
