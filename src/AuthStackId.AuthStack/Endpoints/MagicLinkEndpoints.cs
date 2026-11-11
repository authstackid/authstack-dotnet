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
            ILogger<AuthService> logger) =>
        {
            if (string.IsNullOrWhiteSpace(body.Email) || !IsValidEmail(body.Email))
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.InvalidEmail, "A valid email address is required.");

            var email = body.Email.Trim().ToLowerInvariant();
            var opts  = mlOptions.Value;

            // Every address counts, known or not, so the 429 says nothing about an account. It comes
            // before the locked check so a locked address answers exactly like any other.
            if (!await tokenStore.TryCountSendAsync(email, opts.SendLimit))
                return ContractResults.Error(
                    StatusCodes.Status429TooManyRequests, AuthStackErrorCodes.RateLimited,
                    "Too many sign-in links for this address. Try again later.");

            // Same response either way — a locked address must read exactly like an unknown one.
            var existingUser = await userQuery.FindByEmailAsync(email);
            if (existingUser?.LockedAt is not null)
                return LinkSent();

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

            var link = BuildCallbackUrl(options.Value, rawToken);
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
                return ContractResults.ServerError("The sign-in email could not be built.");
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

            return LinkSent();
        });

        // POST /magic-link/verify { "token": "<raw token>" } — validates the one-time token, finds or
        // creates the user, and answers as /exchange does for a completed sign-in: the refresh cookie
        // and the access token. The link in the email opens the frontend's callback route with the
        // token in the URL fragment, and the page posts it here, so no request log holds the token.
        // The email is already verified (user clicked the link), so new users are auto-created
        // without a separate registration step, mirroring the extension OAuth flow.
        ml.MapPost("verify", async (
            MagicLinkVerifyRequest? body,
            IAuthStackMagicLinkStore tokenStore,
            IAuthStackUserStore users,
            IAuthStackSessionStore sessions,
            IAuthStackHooks hooks,
            IAuthStackStatsStore stats,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            static IResult Locked() =>
                ContractResults.Error(
                    StatusCodes.Status403Forbidden, AuthStackErrorCodes.UserLocked, "This account has been locked.");

            var token = body?.Token;
            if (string.IsNullOrWhiteSpace(token))
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.ValidationError, "token is required.");

            var tokenHash   = HashToken(token);
            var magicToken  = await tokenStore.ConsumeAsync(tokenHash);

            // One answer for a link that is unknown, expired or already used.
            if (magicToken is null)
                return ContractResults.Error(
                    StatusCodes.Status404NotFound, AuthStackErrorCodes.LinkExpired,
                    "This sign-in link has expired or was already used.");

            // Email verified — find or create the user. Magic-link is a passwordless flow;
            // the act of clicking the link constitutes both identity verification and consent.
            AuthStackUser user;
            bool isNew;
            var existing = await users.GetByEmailAsync(magicToken.Email);

            if (existing is not null)
            {
                if (existing.LockedAt is not null)
                    return Locked();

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
                        return Locked();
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

            var sessionId = auth.CreateRefreshToken();
            await sessions.CreateAsync(user.UserId, sessionId, "magic-link", DateTimeOffset.UtcNow.ToString("O"));

            return AuthEndpoints.SignedIn(context, options.Value, auth, user, sessionId, hookResult.RedirectUrl, prefix);
        });
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    // 32 random bytes → URL-safe base64url (no padding).
    // Only the hash is stored; the raw token is only in the email link, and in the request that posts it.
    private static string GenerateToken() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace("+", "-").Replace("/", "_").TrimEnd('=');

    // SHA-256 hex of the raw token — stored in place of the raw value to limit exposure if the
    // token table is breached.
    private static string HashToken(string rawToken) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(rawToken))).ToLowerInvariant();

    // The link carries a live token, so its base comes from configuration only (FrontendUrl, or
    // BackendUrl when that is empty): taken from the Host header, anyone could have a genuine email
    // deliver a victim's token to a host of their own. It opens the frontend's callback route with the
    // token in the URL fragment, which no server ever receives (FrontendCallback.MagicLink).
    private static string BuildCallbackUrl(AuthStackOptions options, string rawToken) =>
        FrontendCallback.MagicLink(options, rawToken);

    // The same answer for a new address, a known one and a locked one, which gets no link.
    private static IResult LinkSent() =>
        ContractResults.Ok(new { message = "If the address can receive email, a sign-in link has been sent." });

    private static bool IsValidEmail(string email)
    {
        try { _ = new MailAddress(email); return true; }
        catch { return false; }
    }
}
