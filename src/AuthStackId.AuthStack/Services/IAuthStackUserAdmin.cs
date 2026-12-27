namespace AuthStackId.AuthStack.Services;

/// <summary>Locks and unlocks a user account. This is the write side of the admin area's User page,
/// and something the app can call directly from its own UI too (see
/// <see href="https://authstack.id/docs/backend/hooks/#the-lock">the lock</see> in the docs)
/// — the dashboard's Lock/Unlock button and the app's own button both end up here.</summary>
/// <remarks>
/// Locking sets <see cref="Models.AuthStackUser.LockedAt"/>/<c>LockedBy</c>/<c>LockReason</c> and
/// deletes every session the user has (<see cref="Storage.IAuthStackSessionStore.DeleteAllForUserAsync"/>).
/// Every sign-in path (OAuth callback, magic-link, registration completion), <c>/refresh</c>, the
/// passkey routes and the admin API refuse a locked user from then on. Access tokens already issued
/// stay valid on the app's own routes until they expire — for immediate effect there, opt into
/// <c>UseAuthStackLockGate()</c>.
/// </remarks>
public interface IAuthStackUserAdmin
{
    /// <param name="userId">The user to lock.</param>
    /// <param name="actorId">The acting admin's user id, recorded as <c>LockedBy</c> and passed to
    /// <see cref="Hooks.IAuthStackHooks.OnUserLockedAsync"/>.</param>
    /// <param name="reason">Short, free text. Shown to admins only.</param>
    Task<UserAdminResult> LockAsync(string userId, string actorId, string? reason);

    /// <param name="userId">The user to unlock.</param>
    /// <param name="actorId">The acting admin's user id, passed to
    /// <see cref="Hooks.IAuthStackHooks.OnUserUnlockedAsync"/>.</param>
    Task<UserAdminResult> UnlockAsync(string userId, string actorId);
}

public enum UserAdminResult
{
    Success,
    NotFound,

    /// <summary>The API refuses to lock the acting user — the self-lock guard keeps an admin from
    /// locking themselves out (see <see href="https://authstack.id/docs/backend/hooks/#the-lock">the
    /// lock</see> in the docs).</summary>
    CannotLockSelf,
}
