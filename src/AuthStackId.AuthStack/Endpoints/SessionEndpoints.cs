using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Hooks;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using static AuthStackId.AuthStack.Endpoints.AuthCookies;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>A session once it exists: <c>/refresh</c> rotates it and hands out a new access token,
/// and <c>/logout</c> ends it.</summary>
internal static class SessionEndpoints
{
    private const int MaxRotationHops = 5;

    // group is the RouteGroupBuilder already scoped to the authstack prefix.
    internal static void MapSessionRoutes(RouteGroupBuilder group, string prefix)
    {
        // POST /refresh
        group.MapPost("refresh", async (
            IAuthStackSessionStore sessions,
            IAuthStackUserStore users,
            IAuthService auth,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            var opts = options.Value;
            var incomingSessionId = context.Request.Cookies[opts.RefreshCookieName];

            // The session id is the refresh cookie itself — a bearer secret for as long as the session
            // lives — so no log line carries it. A line that has to say which session it means gives
            // the fingerprint, the same eight characters the admin area shows for that session.
            // These two are for working out why a browser's refresh failed, so they sit at Debug:
            // Information is the default in production, and a refresh happens every few minutes for
            // every signed-in person.
            logger.LogDebug(
                "[refresh] RefreshCookieName={CookieName} Session={Session} SessionIdleMinutes={IdleMinutes} AbsoluteMinutes={AbsoluteMinutes}",
                opts.RefreshCookieName,
                string.IsNullOrEmpty(incomingSessionId) ? "<null>" : SecretFingerprint.Of(incomingSessionId),
                (object)opts.SessionIdleMinutes,
                (object?)opts.SessionAbsoluteMinutes);

            if (string.IsNullOrEmpty(incomingSessionId))
                return RefreshRefused(AuthStackErrorCodes.SignInRequired);

            var session = await sessions.GetAsync(incomingSessionId);
            logger.LogDebug(
                "[refresh] Session lookup: Found={Found} UserId={UserId} Provider={Provider} IsRotated={IsRotated} ExpiresAt={ExpiresAt} LoginAt={LoginAt}",
                session is not null,
                session?.UserId ?? "<null>",
                session?.Provider ?? "<null>",
                session?.IsRotated,
                session?.ExpiresAt ?? "<null>",
                session?.LoginAt ?? "<null>");
            if (session is null)
                return RefreshRefused(AuthStackErrorCodes.SignInRequired);

            // A rotated tombstone here means the old cookie was replayed after rotation. Within the
            // grace window this is most likely a crossed request (two tabs, or an app tab and a library
            // dashboard tab both refreshing) rather than theft, so it is forwarded to the session that
            // replaced it. Only outside the window — or past the hop cap, or a pre-upgrade tombstone with
            // no recorded successor — is it treated as theft (RFC 6819 §5.2.2.3).
            if (session.IsRotated)
                return await ForwardOrRevokeAsync(sessions, users, auth, opts, context, logger, session, prefix);

            var admission = await SessionAdmission.CheckAsync(
                session, opts, sessions, users, context.RequestServices.GetService<IAuthStackCredentialStore>(), logger, "refresh");
            if (admission.User is not { } user)
            {
                DeleteRefreshCookie(context, opts, prefix);
                return RefreshRefused(admission.RefusalCode!);
            }

            // The successor is made before the swap, not after it. The swap is what turns the old
            // session into a tombstone, and from that moment a crossed request follows the tombstone
            // to its successor: one that doesn't exist yet reads as theft, and every session the
            // user has is revoked. Made first, the successor is always there to be found. It is
            // known to nobody until the swap succeeds, so it is harmless in the meantime.
            // LoginAt is carried forward so the absolute cap anchors to the original sign-in, not the
            // rotation, and so is the passkey, so removing it still finds this session.
            var newSessionId = auth.CreateRefreshToken();
            await sessions.CreateAsync(user.UserId, newSessionId, session.Provider, session.LoginAt, session.CredentialId);

            // Rotate: atomically claim the session via CAS, recording the successor in the same
            // conditional write. A false return means a concurrent /refresh request already rotated
            // this session: its successor is the one to forward to, the same way a direct replay would
            // be, and ours, which nobody holds, is deleted.
            if (!await sessions.MarkRotatedAsync(incomingSessionId, newSessionId))
            {
                logger.LogInformation("[refresh] concurrent_rotation_lost UserId={UserId} — another request won the CAS, forwarding to its successor", session.UserId);
                await sessions.DeleteAsync(newSessionId);
                var raced = await sessions.GetAsync(incomingSessionId);
                if (raced is { IsRotated: true })
                    return await ForwardOrRevokeAsync(sessions, users, auth, opts, context, logger, raced, prefix);
                return RefreshRefused(AuthStackErrorCodes.SignInRequired);
            }

            AppendRefreshCookie(context, opts, newSessionId, prefix);
            var refreshedAccessToken = auth.IssueAccessToken(user);
            // Prevent caching of tokens by browsers and intermediary proxies
            context.Response.Headers.CacheControl = "no-store";
            if (opts.UseAccessTokenCookie)
            {
                AppendAccessTokenCookie(context, opts, refreshedAccessToken);
                return ContractResults.Ok(new { accessTokenInCookie = true });
            }
            return ContractResults.Ok(new { accessToken = refreshedAccessToken });
        });

        // POST /logout
        group.MapPost("logout", async (
            IAuthStackSessionStore sessions,
            IAuthStackHooks hooks,
            IOptions<AuthStackOptions> options,
            HttpContext context,
            ILogger<AuthService> logger) =>
        {
            var opts = options.Value;
            var incomingSessionId = context.Request.Cookies[opts.RefreshCookieName];

            var session = incomingSessionId is not null
                ? await sessions.GetAsync(incomingSessionId)
                : null;

            if (session is not null)
            {
                // The cookie can be one a refresh has since replaced: a tab that never received the
                // response, or a refresh and this logout crossing. Ending only that session would
                // leave its successor, and the person signed in after signing out. So every session
                // it led to goes too, down to the live one. It goes before the hook runs, so the
                // time a crossing refresh has to slip in is one store call, not a hook's worth.
                foreach (var sessionId in await SessionAndSuccessorsAsync(sessions, session))
                    await sessions.DeleteAsync(sessionId);

                // OAuth provider refresh-token revocation is not performed here: the session store
                // never held the provider's OAuth refresh token — only an internal session ID.
                // Provider-side revocation would require storing the OAuth token separately (future work).

                try
                {
                    await hooks.OnSignedOutAsync(session.UserId, session.Provider);
                }
                catch (Exception ex)
                {
                    // Hook failures should not prevent local logout — the sessions are already deleted.
                    logger.LogWarning(ex, "OnSignedOutAsync hook threw during logout for user {UserId}", session.UserId);
                }
            }

            DeleteRefreshCookie(context, opts, prefix);
            if (opts.UseAccessTokenCookie)
                DeleteAccessTokenCookie(context, opts);
            return Results.NoContent();
        });
    }

    /// <summary>The answer to a /refresh with no session to refresh, so the person signs in again.
    /// The code says why: <c>sign_in_required</c> for no session or an expired one,
    /// <c>session_revoked</c> for one that was ended, <c>user_locked</c> for a locked account.</summary>
    private static IResult RefreshRefused(string code) =>
        ContractResults.Error(StatusCodes.Status401Unauthorized, code, code switch
        {
            AuthStackErrorCodes.SessionRevoked => "The session was ended. Sign in again.",
            AuthStackErrorCodes.UserLocked => "This account has been locked.",
            _ => "There is no session. Sign in again.",
        });

    /// <summary>Handles a /refresh request that landed on an already-rotated session: forwards it to the
    /// live session at the end of the rotation chain when every hop is within its grace window, or treats
    /// the replay as theft (RFC 6819 §5.2.2.3) — cascade-revoking the user's sessions — otherwise.</summary>
    private static async Task<IResult> ForwardOrRevokeAsync(
        IAuthStackSessionStore sessions,
        IAuthStackUserStore users,
        IAuthService auth,
        AuthStackOptions opts,
        HttpContext context,
        ILogger logger,
        AuthStackSession tombstone,
        string prefix)
    {
        var successor = await FollowRotationChainAsync(sessions, tombstone, opts);
        if (successor is null)
        {
            logger.LogWarning("[refresh] 401 reason=session_rotated_replayed UserId={UserId} — cascade-revoking all sessions", tombstone.UserId);
            await sessions.DeleteAllForUserAsync(tombstone.UserId);
            DeleteRefreshCookie(context, opts, prefix);
            return RefreshRefused(AuthStackErrorCodes.SessionRevoked);
        }

        // The session it leads to is given a token only if it may have one, as at a plain refresh: a
        // user locked in the meantime, or a passkey removed, is refused here too.
        var admission = await SessionAdmission.CheckAsync(
            successor, opts, sessions, users, context.RequestServices.GetService<IAuthStackCredentialStore>(), logger, "refresh");
        if (admission.User is not { } user)
        {
            DeleteRefreshCookie(context, opts, prefix);
            return RefreshRefused(admission.RefusalCode!);
        }

        AppendRefreshCookie(context, opts, successor.SessionId, prefix);
        var accessToken = auth.IssueAccessToken(user);
        // Prevent caching of tokens by browsers and intermediary proxies
        context.Response.Headers.CacheControl = "no-store";
        if (opts.UseAccessTokenCookie)
        {
            AppendAccessTokenCookie(context, opts, accessToken);
            return ContractResults.Ok(new { accessTokenInCookie = true });
        }
        return ContractResults.Ok(new { accessToken });
    }

    /// <summary>The session in a cookie and every session that replaced it, down to the live one: the
    /// ones a sign-out has to end. Unlike <see cref="FollowRotationChainAsync"/> it ignores the grace
    /// window, since signing out ends the session however long ago it rotated; it stops at the hop cap,
    /// or at a successor that is already gone.</summary>
    private static async Task<List<string>> SessionAndSuccessorsAsync(
        IAuthStackSessionStore sessions, AuthStackSession first)
    {
        var ids = new List<string> { first.SessionId };
        var current = first;
        for (var hop = 0; hop < MaxRotationHops && current.IsRotated && !string.IsNullOrEmpty(current.SuccessorSessionId); hop++)
        {
            var successor = await sessions.GetAsync(current.SuccessorSessionId);
            if (successor is null)
                break;

            ids.Add(successor.SessionId);
            current = successor;
        }
        return ids;
    }

    /// <summary>Follows a rotation tombstone's SuccessorSessionId chain to the live session it leads to.
    /// Each hop must be within AuthStackOptions.RotationGraceSeconds of its own RotatedAt, so a chain of
    /// crossed requests converges on one live session while a genuinely stale replay does not. Returns
    /// null — treated as theft by the caller — when a tombstone has no recorded successor (written before
    /// this field existed), a hop is outside its window, the chain exceeds the hop cap, or a successor
    /// cannot be found.</summary>
    private static async Task<AuthStackSession?> FollowRotationChainAsync(
        IAuthStackSessionStore sessions, AuthStackSession tombstone, AuthStackOptions opts)
    {
        var current = tombstone;
        for (var hop = 0; hop < MaxRotationHops; hop++)
        {
            if (string.IsNullOrEmpty(current.SuccessorSessionId) || string.IsNullOrEmpty(current.RotatedAt))
                return null;

            if (!DateTimeOffset.TryParse(current.RotatedAt, out var rotatedAt)
                || rotatedAt.AddSeconds(opts.RotationGraceSeconds) < DateTimeOffset.UtcNow)
                return null;

            var successor = await sessions.GetAsync(current.SuccessorSessionId);
            if (successor is null)
                return null;

            if (!successor.IsRotated)
                return successor;

            current = successor;
        }
        return null;
    }
}
