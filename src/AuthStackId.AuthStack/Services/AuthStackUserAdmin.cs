using AuthStackId.AuthStack.Hooks;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Services;

/// <summary>One shared implementation composed over the core storage interfaces — locking a user
/// needs nothing backend-specific, so unlike IAuthStackUserQuery this is not registered per store.</summary>
internal class AuthStackUserAdmin(
    IAuthStackUserStore users,
    IAuthStackSessionStore sessions,
    IAuthStackHooks hooks,
    IAuthStackStatsStore stats,
    IAuthStackAuditStore audit,
    ILogger<AuthStackUserAdmin> logger) : IAuthStackUserAdmin
{
    public async Task<UserAdminResult> LockAsync(string userId, string actorId, string? reason)
    {
        if (string.Equals(userId, actorId, StringComparison.Ordinal))
            return UserAdminResult.CannotLockSelf;

        var user = await users.GetAsync(userId);
        if (user is null)
            return UserAdminResult.NotFound;

        // Locked already: nothing to count or record. Locking again would count the user a second time and
        // overwrite who locked them and when. The sessions go again, though: one made by a sign-in that
        // finished after the first lock is still there, and locking is how an admin ends it.
        if (user.LockedAt is not null)
        {
            await sessions.DeleteAllForUserAsync(userId);
            return UserAdminResult.Success;
        }

        // A note for admins: the tail of one longer than the store can hold is not worth a failure.
        if (reason is not null)
            reason = AuthStackLimits.Clamp(reason, AuthStackLimits.LockReasonLength);

        user.LockedAt = DateTimeOffset.UtcNow.ToString("O");
        user.LockedBy = actorId;
        user.LockReason = reason;
        await users.SaveAsync(user);

        // Access tokens already issued stay valid until they expire regardless — this only stops
        // the locked user from refreshing to a new one.
        await sessions.DeleteAllForUserAsync(userId);

        // A live gauge, not a period flow like SignUps/ActiveUsers — kept in "all-time" only, and
        // rebuildable by RunBackfill (a scan over LockedAt, unlike ActiveUsers) if it ever drifts.
        try { await stats.IncrementAsync([new StatsCounterUpdate("all-time", "Locked", 1)]); }
        catch (Exception ex) { logger.LogWarning(ex, "Locked counter update failed for user {UserId}", userId); }

        try { await audit.RecordAsync(new AuditEntry(userId, actorId, "lock", reason, user.LockedAt)); }
        catch (Exception ex) { logger.LogWarning(ex, "Audit log write failed for user {UserId}", userId); }

        try { await hooks.OnUserLockedAsync(userId, actorId, reason); }
        catch (Exception ex) { logger.LogWarning(ex, "OnUserLockedAsync hook threw for user {UserId}", userId); }

        return UserAdminResult.Success;
    }

    public async Task<UserAdminResult> UnlockAsync(string userId, string actorId)
    {
        var user = await users.GetAsync(userId);
        if (user is null)
            return UserAdminResult.NotFound;

        // Not locked: nothing to undo. Unlocking would subtract a user who was never counted.
        if (user.LockedAt is null)
            return UserAdminResult.Success;

        user.LockedAt = null;
        user.LockedBy = null;
        user.LockReason = null;
        await users.SaveAsync(user);

        try { await stats.IncrementAsync([new StatsCounterUpdate("all-time", "Locked", -1)]); }
        catch (Exception ex) { logger.LogWarning(ex, "Locked counter update failed for user {UserId}", userId); }

        try { await audit.RecordAsync(new AuditEntry(userId, actorId, "unlock", null, DateTimeOffset.UtcNow.ToString("O"))); }
        catch (Exception ex) { logger.LogWarning(ex, "Audit log write failed for user {UserId}", userId); }

        try { await hooks.OnUserUnlockedAsync(userId, actorId); }
        catch (Exception ex) { logger.LogWarning(ex, "OnUserUnlockedAsync hook threw for user {UserId}", userId); }

        return UserAdminResult.Success;
    }
}
