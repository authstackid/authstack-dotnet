using System.Diagnostics;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Email;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Endpoints;

internal static class MagicLinkEndpoints
{
    /// <summary>The provider name magic-link sessions and sign-in hooks carry.</summary>
    internal const string ProviderName = "magic-link";

    // group is the RouteGroupBuilder already scoped to the authstack prefix.
    internal static void MapMagicLinkRoutes(RouteGroupBuilder group, string prefix)
    {
        var ml = group.MapGroup("magic-link");

        // POST /magic-link/send — accepts an email and sends a signed one-time link.
        // Always returns the same 200 response regardless of whether the email is known,
        // preventing email enumeration. Sends are limited per address (MagicLinkOptions.SendLimit);
        // limiting per client is the app's to add in middleware or a gateway.
        ml.MapPost("send", async (
            JsonBody<MagicLinkRequestBody> json,
            IAuthStackMagicLinkStore tokenStore,
            IAuthStackUserQuery userQuery,
            IMagicLinkEmailTemplate template,
            IEmailSender emailSender,
            EmailSendTimes sendTimes,
            IOptions<MagicLinkOptions> mlOptions,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            // The link opens the frontend of the site the request is on. A request on none of the
            // app's sites gets no link, and counts no send against the address.
            if (AuthStackSite.For(context, options.Value, logger) is not { } site)
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.ValidationError,
                    "This address is not one of the app's sites, so no sign-in link is sent from here.");

            if (json.Failed)
                return json.Error;
            if (!SignInEmail.TryNormalize(json.Value.Email, out var email))
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.InvalidEmail, "A valid email address is required.");

            var opts = mlOptions.Value;

            // Every address counts, known or not, so the 429 says nothing about an account. It comes
            // before the locked check so a locked address answers exactly like any other.
            if (!await tokenStore.TryCountSendAsync(email, opts.SendLimit))
                return ContractResults.Error(
                    StatusCodes.Status429TooManyRequests, AuthStackErrorCodes.RateLimited,
                    "Too many sign-in links for this address. Try again later.");

            // Only the hash is stored: the raw token is only in the email link, and in the request
            // that posts it, so a leaked token table holds no link that works. A locked address gets a
            // token too, so it costs the store what any other address does. No one can use that token:
            // its link is never sent, and verify refuses a locked account.
            var rawToken  = SecretTokens.New();
            var tokenHash = SecretTokens.Sha256Hex(rawToken);
            var expiresAt = DateTimeOffset.UtcNow.AddMinutes(opts.TokenTtlMinutes);

            await tokenStore.StoreAsync(new MagicLinkToken
            {
                TokenHash = tokenHash,
                Email     = email,
                ExpiresAt = expiresAt.ToString("O"),
                Ttl       = expiresAt.ToUnixTimeSeconds(),
            });

            // Same response either way — a locked address must read exactly like an unknown one, in its
            // time too: it gets no email, so it waits as long as building and sending one takes.
            var existingUser = await userQuery.FindByEmailAsync(email);
            if (existingUser?.LockedAt is not null)
            {
                await sendTimes.MagicLink.WaitAsync();
                return LinkSent();
            }

            var started = Stopwatch.GetTimestamp();
            var link = BuildCallbackUrl(options.Value, site, rawToken);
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

            sendTimes.MagicLink.Record(Stopwatch.GetElapsedTime(started));
            return LinkSent();
        });

        // POST /magic-link/verify { "token": "<raw token>" } — validates the one-time token, finds or
        // creates the user, and answers as /exchange does for a completed sign-in: the refresh cookie
        // and the access token. The link in the email opens the frontend's callback route with the
        // token in the URL fragment, and the page posts it here, so no request log holds the token.
        // The email is already verified (user clicked the link), so new users are auto-created
        // without a separate registration step, mirroring the extension OAuth flow.
        ml.MapPost("verify", async (
            JsonBody<MagicLinkVerifyRequest> json,
            IAuthStackMagicLinkStore tokenStore,
            SignInService signIn,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            if (json.Failed)
                return json.Error;
            var token = json.Value.Token;
            if (string.IsNullOrWhiteSpace(token))
                return ContractResults.Error(
                    StatusCodes.Status400BadRequest, AuthStackErrorCodes.ValidationError, "token is required.");

            var tokenHash   = SecretTokens.Sha256Hex(token);
            var magicToken  = await tokenStore.ConsumeAsync(tokenHash);

            // One answer for a link that is unknown, expired or already used.
            if (magicToken is null)
                return ContractResults.Error(
                    StatusCodes.Status404NotFound, AuthStackErrorCodes.LinkExpired,
                    "This sign-in link has expired or was already used.");

            // Email verified — find or create the user. Magic-link is a passwordless flow;
            // the act of clicking the link constitutes both identity verification and consent, so a new
            // address gets an account at once, named after the address until the app's hook renames it.
            // Two clicks of one link that race to make it sign in to the same one.
            var lookup = await signIn.FindOrCreateAsync(
                magicToken.Email, ProviderName, subject: null, new NewAccount(magicToken.Email));
            if (lookup.Account is not { } account)
                return ContractResults.Error(
                    StatusCodes.Status403Forbidden, AuthStackErrorCodes.UserLocked, "This account has been locked.");

            var signedIn = await signIn.SignInAsync(account, AuthStackSite.For(context, options.Value, logger));
            return TokenResponse.For(
                context, options.Value, auth, signedIn.User, signedIn.SessionId, prefix,
                status: "ok", redirectUrl: signedIn.RedirectUrl);
        });
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    // The link carries a live token, so its base comes from configuration only (the site's FrontendUrl,
    // or its BackendUrl when that is empty): taken from the Host header, anyone could have a genuine
    // email deliver a victim's token to a host of their own. The request's address only picks which of
    // the configured sites it is (AuthStackSite). It opens the frontend's callback route with the token
    // in the URL fragment, which no server ever receives (FrontendCallback.MagicLink).
    private static string BuildCallbackUrl(AuthStackOptions options, AuthStackSite site, string rawToken) =>
        FrontendCallback.MagicLink(options, site, rawToken);

    // The same answer for a new address, a known one and a locked one, which gets no link but waits
    // as long as sending one takes.
    private static IResult LinkSent() =>
        ContractResults.Ok(new { message = "If the address can receive email, a sign-in link has been sent." });
}
