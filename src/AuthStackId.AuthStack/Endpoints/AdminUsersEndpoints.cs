using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Services;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using static AuthStackId.AuthStack.Endpoints.AdminEndpoints;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>The admin API's users: list and find them, show one, lock and unlock, and end their
/// sessions. Mapped by <see cref="AdminEndpoints.AddAdminRoutes"/>.</summary>
internal static class AdminUsersEndpoints
{
    /// <summary>Newest-first, 25 a page (fixed — no client-supplied page size), or an exact match
    /// when email or userId is given. Same {users, nextCursor} envelope either way so the page
    /// doesn't need two response shapes.</summary>
    internal static async Task<IResult> GetUsers(
        IAuthStackUserQuery userQuery, string? email, string? userId, string? cursor)
    {
        if (!string.IsNullOrWhiteSpace(email))
            return Results.Json(await SingleResultAsync(userQuery.FindByEmailAsync(email)), AdminJson);

        if (!string.IsNullOrWhiteSpace(userId))
            return Results.Json(await SingleResultAsync(userQuery.FindByIdAsync(userId)), AdminJson);

        var page = await userQuery.ListNewestFirstAsync(cursor);
        return Results.Json(new { users = page.Users.Select(ToUserSummary), nextCursor = page.NextCursor }, AdminJson);

        async Task<object> SingleResultAsync(Task<AuthStackUser?> lookup)
        {
            var user = await lookup;
            object[] users = user is null ? [] : [ToUserSummary(user)];
            return new { users, nextCursor = (string?)null };
        }
    }

    /// <summary>Profile, provider identities with first/last seen, active sessions (never the
    /// session id itself, only a short fingerprint — see SecretFingerprint), and recent admin activity
    /// against this user.</summary>
    internal static async Task<IResult> GetUser(
        string userId, IAuthStackUserQuery userQuery, IAuthStackSessionQuery sessionQuery, IAuthStackAuditStore audit)
    {
        var user = await userQuery.FindByIdAsync(userId);
        if (user is null)
            return Results.NotFound();

        var sessions = await sessionQuery.GetActiveSessionsAsync(userId);
        var auditHistory = await audit.GetForUserAsync(userId);
        return Results.Json(new
        {
            userId = user.UserId,
            email = user.Email,
            name = user.Name,
            createdAt = user.CreatedAt,
            lastLoginAt = user.LastLoginAt,
            lockedAt = user.LockedAt,
            lockedBy = user.LockedBy,
            lockReason = user.LockReason,
            identities = user.Identities.Select(kv => new
            {
                provider = kv.Key,
                firstSeenAt = kv.Value.FirstSeenAt,
                lastSeenAt = kv.Value.LastSeenAt,
            }),
            sessions = sessions.Select(s => new
            {
                fingerprint = SecretFingerprint.Of(s.SessionId),
                provider = s.Provider,
                loginAt = s.LoginAt,
                expiresAt = s.ExpiresAt,
            }),
            auditHistory = auditHistory.Select(a => new
            {
                actorId = a.ActorId,
                action = a.Action,
                detail = a.Detail,
                createdAt = a.CreatedAt,
            }),
        }, AdminJson);
    }

    /// <summary>Body for the lock endpoint — reason is optional and admin-entered, never shown to
    /// the locked user.</summary>
    internal record LockRequest(string? Reason);

    internal static async Task<IResult> LockUser(
        string userId, LockRequest? body, HttpContext context, IAuthStackUserAdmin userAdmin)
    {
        var actorId = context.User.FindFirst("sub")?.Value;
        if (actorId is null)
            return Results.Unauthorized();

        var result = await userAdmin.LockAsync(userId, actorId, body?.Reason);
        return result switch
        {
            UserAdminResult.Success => Results.NoContent(),
            UserAdminResult.NotFound => Results.NotFound(),
            UserAdminResult.CannotLockSelf => Results.Json(
                new { error = "cannot_lock_self", message = "You cannot lock your own account." },
                AdminJson,
                statusCode: StatusCodes.Status400BadRequest),
            _ => Results.Problem(statusCode: StatusCodes.Status500InternalServerError),
        };
    }

    internal static async Task<IResult> UnlockUser(string userId, HttpContext context, IAuthStackUserAdmin userAdmin)
    {
        var actorId = context.User.FindFirst("sub")?.Value;
        if (actorId is null)
            return Results.Unauthorized();

        var result = await userAdmin.UnlockAsync(userId, actorId);
        return result == UserAdminResult.NotFound ? Results.NotFound() : Results.NoContent();
    }

    /// <summary>Signs the user out of every device at once — the same DeleteAllForUserAsync a lock
    /// uses, callable on its own without locking the account.</summary>
    internal static async Task<IResult> SignOutEverywhere(
        string userId, HttpContext context, IAuthStackUserQuery userQuery, IAuthStackSessionStore sessions,
        IAuthStackAuditStore audit, ILogger<LogCategory> logger)
    {
        var actorId = context.User.FindFirst("sub")?.Value;
        if (actorId is null)
            return Results.Unauthorized();

        var user = await userQuery.FindByIdAsync(userId);
        if (user is null)
            return Results.NotFound();

        await sessions.DeleteAllForUserAsync(userId);

        try { await audit.RecordAsync(new AuditEntry(userId, actorId, "sign_out_everywhere", null, DateTimeOffset.UtcNow.ToString("O"))); }
        catch (Exception ex) { logger.LogWarning(ex, "Audit log write failed for user {UserId}", userId); }

        return Results.NoContent();
    }

    /// <summary>Revokes one session, named by the fingerprint the User page showed — never the
    /// session id, which the admin API never returns (see SecretFingerprint).</summary>
    internal static async Task<IResult> RevokeSession(
        string userId, string fingerprint, HttpContext context, IAuthStackSessionQuery sessionQuery,
        IAuthStackSessionStore sessions, IAuthStackAuditStore audit, ILogger<LogCategory> logger)
    {
        var actorId = context.User.FindFirst("sub")?.Value;
        if (actorId is null)
            return Results.Unauthorized();

        var active = await sessionQuery.GetActiveSessionsAsync(userId);
        var match = active.FirstOrDefault(s => SecretFingerprint.Of(s.SessionId) == fingerprint);
        if (match is null)
            return Results.NotFound();

        await sessions.DeleteAsync(match.SessionId);

        try { await audit.RecordAsync(new AuditEntry(userId, actorId, "revoke_session", fingerprint, DateTimeOffset.UtcNow.ToString("O"))); }
        catch (Exception ex) { logger.LogWarning(ex, "Audit log write failed for user {UserId}", userId); }

        return Results.NoContent();
    }

    private static object ToUserSummary(AuthStackUser user) => new
    {
        userId = user.UserId,
        email = user.Email,
        name = user.Name,
        createdAt = user.CreatedAt,
        lastLoginAt = user.LastLoginAt,
        lockedAt = user.LockedAt,
        providers = user.Identities.Keys,
    };
}
