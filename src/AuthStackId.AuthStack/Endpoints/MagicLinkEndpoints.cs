using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Email;
using AuthStackId.AuthStack.Hooks;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Statistics;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Endpoints;

internal static class MagicLinkEndpoints
{
    // group is the RouteGroupBuilder already scoped to the authstack prefix.
    internal static void MapMagicLinkRoutes(RouteGroupBuilder group, string prefix)
    {
        var ml = group.MapGroup("magic-link");

        // POST /magic-link/send — accepts an email and sends a signed one-time link.
        // Always returns the same 200 response regardless of whether the email is known,
        // preventing email enumeration. Sends are limited per address (MagicLinkOptions.SendLimit);
        // limiting per client is the app's to add in middleware or a gateway.
        ml.MapPost("send", async (
            MagicLinkRequestBody body,
            IAuthStackMagicLinkStore tokenStore,
            IAuthStackUserQuery userQuery,
            IMagicLinkEmailTemplate template,
            IEmailSender emailSender,
            IOptions<MagicLinkOptions> mlOptions,
            IOptions<AuthStackOptions> options,
            HttpRequest request,
            ILogger<AuthService> logger) =>
        {
            if (string.IsNullOrWhiteSpace(body.Email) || !IsValidEmail(body.Email))
                return Results.BadRequest(new { error = "invalid_email", message = "A valid email address is required." });

            var email = body.Email.Trim().ToLowerInvariant();
            var opts  = mlOptions.Value;

            // Every address counts, known or not, so the 429 says nothing about an account. It comes
            // before the locked check so a locked address answers exactly like any other.
            if (!await tokenStore.TryCountSendAsync(email, opts.SendLimit))
                return Results.Json(
                    new { error = AuthStackErrorCodes.RateLimited, message = "Too many sign-in links for this address. Try again later." },
                    statusCode: StatusCodes.Status429TooManyRequests);

            // Same response either way — a locked address must read exactly like an unknown one.
            var existingUser = await userQuery.FindByEmailAsync(email);
            if (existingUser?.LockedAt is not null)
                return Results.Ok(new { message = "If an account exists, a sign-in link has been sent." });

            var rawToken  = GenerateToken();
            var tokenHash = HashToken(rawToken);
            var expiresAt = DateTimeOffset.UtcNow.AddMinutes(opts.TokenTtlMinutes);

            await tokenStore.StoreAsync(new MagicLinkToken
            {
                TokenHash = tokenHash,
                Email     = email,
                ExpiresAt = expiresAt.ToString("O"),
                Ttl       = expiresAt.ToUnixTimeSeconds(),
            });

            var link = BuildCallbackUrl(options.Value, request, prefix, rawToken);
            var ctx  = new MagicLinkTemplateContext
            {
                Link             = link,
                ExpiryMinutes    = opts.TokenTtlMinutes,
                RecipientAddress = email,
            };

            MagicLinkEmailContent content;
            try
            {
                content = await template.BuildAsync(ctx);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Magic-link template build failed for {Email}", email);
                return Results.Problem(statusCode: 500, title: "Failed to build sign-in email.");
            }

            try
            {
                await emailSender.SendAsync(new EmailMessage
                {
                    To      = email,
                    From    = opts.FromAddress,
                    Subject = content.Subject,
                    Html    = content.Html,
                    Text    = content.Text,
                });
            }
            catch (Exception ex)
            {
                // Delivery failures are logged but not surfaced — the same response is returned
                // either way to avoid leaking whether the send succeeded.
                logger.LogError(ex, "Magic-link email delivery failed for {Email}", email);
            }

            return Results.Ok(new { message = "If an account exists, a sign-in link has been sent." });
        });

        // GET /magic-link/verify?token=... — validates the one-time token, finds or creates the
        // user, and bridges into the existing /exchange flow by writing a completed state entry.
        // The email is already verified (user clicked the link), so new users are auto-created
        // without a separate registration step, mirroring the extension OAuth flow.
        ml.MapGet("verify", async (
            string token,
            IAuthStackMagicLinkStore tokenStore,
            IAuthStackUserStore users,
            IAuthStackSessionStore sessions,
            IAuthStackStateStore authStates,
            IAuthStackHooks hooks,
            IAuthStackStatsStore stats,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpRequest request,
            ILogger<AuthService> logger) =>
        {
            var frontendBase = BuildFrontendBase(options.Value, request);
            var useHash      = options.Value.UseHashCallback;
            var errorPath    = useHash ? "/#/auth/callback?error=" : "/auth/callback?error=";

            if (string.IsNullOrWhiteSpace(token))
                return Results.BadRequest(new { error = "token_invalid", message = "token is required." });

            var tokenHash   = HashToken(token);
            var magicToken  = await tokenStore.ConsumeAsync(tokenHash);

            if (magicToken is null)
                return Results.Redirect($"{frontendBase}{errorPath}link_expired");

            // Email verified — find or create the user. Magic-link is a passwordless flow;
            // the act of clicking the link constitutes both identity verification and consent.
            AuthStackUser user;
            bool isNew;
            var existing = await users.GetByEmailAsync(magicToken.Email);

            if (existing is not null)
            {
                if (existing.LockedAt is not null)
                    return Results.Redirect($"{frontendBase}{errorPath}user_locked");

                user  = existing;
                isNew = false;
                user.LastLoginAt = DateTimeOffset.UtcNow.ToString("O");
                await users.SaveAsync(user);
            }
            else
            {
                user = new AuthStackUser
                {
                    UserId      = Guid.NewGuid().ToString("N"),
                    Email       = magicToken.Email,
                    Name        = magicToken.Email, // placeholder — app can update via hooks
                    CreatedAt   = DateTimeOffset.UtcNow.ToString("O"),
                    LastLoginAt = DateTimeOffset.UtcNow.ToString("O"),
                };
                isNew = true;
                try { await users.CreateAsync(user); }
                catch (InvalidOperationException)
                {
                    // Race: concurrent clicks of the same link; the other request already created the user.
                    user  = (await users.GetByEmailAsync(magicToken.Email))!;
                    if (user.LockedAt is not null)
                        return Results.Redirect($"{frontendBase}{errorPath}user_locked");
                    isNew = false;
                    user.LastLoginAt = DateTimeOffset.UtcNow.ToString("O");
                    await users.SaveAsync(user);
                }
            }

            AuthStackResult hookResult;
            try { hookResult = await hooks.OnSignedInAsync(user, "magic-link", isNew); }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "OnSignedInAsync hook threw for magic-link user {UserId}", user.UserId);
                hookResult = new AuthStackResult();
            }
            await SignInStatsRecorder.RecordAsync(stats, user.UserId, isNew, logger);

            // Bridge into the existing /exchange flow: create a completed state entry so the
            // frontend can exchange the nonce for tokens without tokens ever appearing in a URL.
            var loginAt   = DateTimeOffset.UtcNow.ToString("O");
            var sessionId = auth.CreateRefreshToken();
            await sessions.CreateAsync(user.UserId, sessionId, "magic-link", loginAt);

            var nonce = auth.CreateRefreshToken();
            await authStates.CreateAsync(nonce);
            await authStates.CompleteAsync(nonce, user.UserId, sessionId, hookResult.RedirectUrl);

            var callbackPath = useHash ? "/#/auth/callback?nonce=" : "/auth/callback?nonce=";
            return Results.Redirect($"{frontendBase}{callbackPath}{Uri.EscapeDataString(nonce)}");
        });
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    // 32 random bytes → URL-safe base64url (no padding).
    // Only the hash is stored; the raw token is only in the email link and the callback URL.
    private static string GenerateToken() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace("+", "-").Replace("/", "_").TrimEnd('=');

    // SHA-256 hex of the raw token — stored in place of the raw value to limit exposure if the
    // token table is breached.
    private static string HashToken(string rawToken) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(rawToken))).ToLowerInvariant();

    private static string BuildCallbackUrl(AuthStackOptions options, HttpRequest request, string prefix, string rawToken)
    {
        var baseUrl = string.IsNullOrEmpty(options.BackendUrl)
            ? $"{request.Scheme}://{request.Host}"
            : options.BackendUrl;
        return $"{baseUrl}/{prefix.Trim('/')}/magic-link/verify?token={Uri.EscapeDataString(rawToken)}";
    }

    private static string BuildFrontendBase(AuthStackOptions options, HttpRequest request)
    {
        if (!string.IsNullOrEmpty(options.FrontendUrl)) return options.FrontendUrl;
        if (!string.IsNullOrEmpty(options.BackendUrl))  return options.BackendUrl;
        return $"{request.Scheme}://{request.Host}";
    }

    private static bool IsValidEmail(string email)
    {
        try { _ = new MailAddress(email); return true; }
        catch { return false; }
    }
}
