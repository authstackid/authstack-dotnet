using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Services;

/// <summary>What <see cref="SessionAdmission"/> decided: the user the session may give a token to, or
/// the code of the refusal.</summary>
internal readonly record struct Admission(AuthStackUser? User, string? RefusalCode);

/// <summary>
/// The one answer to "may this session be given a token?", asked wherever a session that already
/// exists gets one: <c>/refresh</c> for the session in the cookie, <c>/refresh</c> again for the
/// session a crossed request is forwarded to, and <c>/exchange</c> for the session a sign-in has just
/// made.
/// </summary>
/// <remarks>
/// <para>
/// It was written out in <c>/refresh</c> alone, so the other two gave a token to a locked user, to a
/// session whose passkey had been removed and to one past the absolute cap.
/// </para>
/// <para>
/// A refusal also ends what it refuses, so the next request finds nothing to ask about: the session
/// for an idle or capped one, every session of the user for a locked one, every session of the passkey
/// for a removed one. A user who isn't found ends nothing: there is no one to name.
/// </para>
/// </remarks>
internal static class SessionAdmission
{
    /// <param name="session">The live session to check, never a rotation tombstone.</param>
    /// <param name="credentials">Where passkeys are kept, or null when the app has none registered.</param>
    /// <param name="route">The endpoint asking, for the log line that records a refusal.</param>
    internal static async Task<Admission> CheckAsync(
        AuthStackSession session,
        AuthStackOptions options,
        IAuthStackSessionStore sessions,
        IAuthStackUserStore users,
        IAuthStackCredentialStore? credentials,
        ILogger logger,
        string route)
    {
        // DynamoDB TTL eviction may lag by up to ~48h, so the idle expiry is enforced here, at the
        // application level, to make it immediate. The InMemory store enforces it too, redundantly.
        if (!DateTimeOffset.TryParse(session.ExpiresAt, out var expiresAt) || expiresAt < DateTimeOffset.UtcNow)
        {
            LogRefusal(logger, route, "session_idle_expired", session.UserId);
            await sessions.DeleteAsync(session.SessionId);
            return Refused(AuthStackErrorCodes.SignInRequired);
        }

        var user = await users.GetAsync(session.UserId);
        if (user is null)
        {
            // A session of a user who is gone is not an ordinary expiry, so it is a warning.
            logger.LogWarning("[{Route}] refused reason=user_not_found UserId={UserId}", route, session.UserId);
            return Refused(AuthStackErrorCodes.SignInRequired);
        }

        if (user.LockedAt is not null)
        {
            LogRefusal(logger, route, "user_locked", user.UserId);
            await sessions.DeleteAllForUserAsync(user.UserId);
            return Refused(AuthStackErrorCodes.UserLocked);
        }

        // A passkey session lives only as long as its passkey. Removing the passkey deletes the
        // sessions it signed in, but a sign-in or refresh in flight at that moment can still write
        // one afterwards — this is where that one ends.
        if (session.CredentialId is { } credentialId
            && credentials is not null
            && await credentials.GetAsync(credentialId) is null)
        {
            LogRefusal(logger, route, "passkey_removed", user.UserId);
            await sessions.DeleteAllForCredentialAsync(user.UserId, credentialId);
            return Refused(AuthStackErrorCodes.SessionRevoked);
        }

        // The absolute cap: once the original sign-in time plus the limit has passed, the session is
        // over whatever its recent activity.
        if (options.SessionAbsoluteMinutes.HasValue
            && DateTimeOffset.TryParse(session.LoginAt, out var loginAt)
            && loginAt.AddMinutes(options.SessionAbsoluteMinutes.Value) < DateTimeOffset.UtcNow)
        {
            logger.LogInformation(
                "[{Route}] refused reason=absolute_cap_exceeded UserId={UserId} LoginAt={LoginAt} CapMinutes={Cap}",
                route, user.UserId, session.LoginAt, options.SessionAbsoluteMinutes);
            await sessions.DeleteAsync(session.SessionId);
            return Refused(AuthStackErrorCodes.SignInRequired);
        }

        return new Admission(user, RefusalCode: null);
    }

    private static Admission Refused(string code) => new(User: null, code);

    private static void LogRefusal(ILogger logger, string route, string reason, string userId) =>
        logger.LogInformation("[{Route}] refused reason={Reason} UserId={UserId}", route, reason, userId);
}
