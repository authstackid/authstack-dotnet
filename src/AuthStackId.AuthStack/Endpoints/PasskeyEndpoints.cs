using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Hooks;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Statistics;
using AuthStackId.AuthStack.Storage;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using Base64Url = System.Buffers.Text.Base64Url;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>WebAuthn registration and sign-in. Both ceremonies are fetch calls from authstack-ui,
/// not navigations, so they answer with bodies and issue the session directly, the way /register
/// does — there is no nonce and no /exchange.</summary>
internal static class PasskeyEndpoints
{
    /// <summary>The provider name passkey sessions and sign-in hooks carry.</summary>
    internal const string ProviderName = "passkey";

    // group is the RouteGroupBuilder already scoped to the authstack prefix.
    internal static void MapPasskeyRoutes(RouteGroupBuilder group, string prefix, IServiceProvider services)
    {
        var passkey = group.MapGroup("passkey");

        PasskeyRegistrationEndpoints.MapRegistrationRoutes(passkey, prefix, services);
        PasskeySignInEndpoints.MapSignInRoutes(passkey, prefix);
        PasskeyDeviceEndpoints.MapDeviceRoutes(passkey);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    internal static async Task<PasskeyChallenge> CreateChallengeAsync(
        IAuthStackChallengeStore challenges, PasskeyOptions options, string? userId, string? email)
    {
        var expiresAt = DateTimeOffset.UtcNow.AddMinutes(options.ChallengeTtlMinutes);
        var challenge = new PasskeyChallenge
        {
            ChallengeId = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)),
            Challenge   = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)),
            UserId      = userId,
            Email       = email,
            ExpiresAt   = expiresAt.ToString("O"),
            Ttl         = expiresAt.ToUnixTimeSeconds(),
        };
        await challenges.CreateAsync(challenge);
        return challenge;
    }

    // One salt for the whole app, so a passkey gives the same output at every sign-in. A salt per
    // credential can't work with conditional UI: at login/begin nobody knows which passkey answers.
    internal static AuthenticationExtensionsClientInputs? PrfExtension(PasskeyOptions options) =>
        options.EnablePrf
            ? new AuthenticationExtensionsClientInputs
            {
                PRF = new AuthenticationExtensionsPRFInputs
                {
                    Eval = new AuthenticationExtensionsPRFValues { First = PrfSalt(options.RelyingPartyId) },
                },
            }
            : null;

    /// <summary>The app's PRF salt: SHA-256 of "authstack-prf-v1:" and the RP ID. Not a secret.</summary>
    internal static byte[] PrfSalt(string relyingPartyId) =>
        SHA256.HashData(Encoding.UTF8.GetBytes("authstack-prf-v1:" + relyingPartyId));

    /// <summary>Issues the session and the access token, as /register does for an OAuth sign-up. The
    /// session records the passkey that signed it in, so removing that passkey can end it.</summary>
    internal static async Task<IResult> SignInAsync(
        AuthStackUser user, string credentialId, bool isNew, IAuthStackHooks hooks, IAuthStackStatsStore stats,
        IAuthStackSessionStore sessions, IAuthService auth, AuthStackOptions opts, HttpContext context,
        string prefix, ILogger logger)
    {
        AuthStackResult hookResult;
        try { hookResult = await hooks.OnSignedInAsync(user, ProviderName, isNew); }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "OnSignedInAsync hook threw for passkey user {UserId}", user.UserId);
            hookResult = new AuthStackResult();
        }
        await SignInStatsRecorder.RecordAsync(stats, user.UserId, isNew, logger);

        var sessionId = auth.CreateRefreshToken();
        await sessions.CreateAsync(user.UserId, sessionId, ProviderName, DateTimeOffset.UtcNow.ToString("O"), credentialId);

        // Prevent caching of tokens by browsers and intermediary proxies
        context.Response.Headers.CacheControl = "no-store";
        AuthCookies.AppendRefreshCookie(context, opts, sessionId, prefix);
        var accessToken = auth.IssueAccessToken(user);
        var redirectUrl = HookRedirect.Of(hookResult, opts, logger);
        if (opts.UseAccessTokenCookie)
        {
            AuthCookies.AppendAccessTokenCookie(context, opts, accessToken);
            return ContractResults.Ok(new { accessTokenInCookie = true, redirectUrl });
        }
        return ContractResults.Ok(new { accessToken, redirectUrl });
    }

    /// <summary>The user AuthStack's own access token names: a bearer header, or in cookie mode its
    /// cookie. The same validation the admin API uses — no dependency on the app's JWT setup.</summary>
    internal static async Task<AuthStackUser?> GetSignedInUserAsync(
        HttpContext context, IAuthService auth, IAuthStackUserStore users, AuthStackOptions opts)
    {
        const string bearerPrefix = "Bearer ";
        var header = context.Request.Headers.Authorization.ToString();
        var token = header.StartsWith(bearerPrefix, StringComparison.OrdinalIgnoreCase)
            ? header[bearerPrefix.Length..].Trim()
            : opts.UseAccessTokenCookie ? context.Request.Cookies[opts.AccessTokenCookieName] : null;
        if (string.IsNullOrEmpty(token))
            return null;

        var userId = auth.ValidateAccessToken(token)?.FindFirst("sub")?.Value;
        return userId is null ? null : await users.GetAsync(userId);
    }

    internal static JsonElement ToJsonElement(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.Clone();
    }

    internal static IResult Error(int statusCode, string code, string message) =>
        ContractResults.Error(statusCode, code, message);

    internal static IResult ChallengeInvalid() =>
        Error(StatusCodes.Status400BadRequest, AuthStackErrorCodes.ChallengeInvalid, "The request expired. Please try again.");

    internal static IResult PasskeyInvalid() =>
        Error(StatusCodes.Status401Unauthorized, AuthStackErrorCodes.PasskeyInvalid, "The passkey could not be verified.");

    internal static IResult Locked() =>
        Error(StatusCodes.Status403Forbidden, AuthStackErrorCodes.UserLocked, "This account has been locked.");
}
