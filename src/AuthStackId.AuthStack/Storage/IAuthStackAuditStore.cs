namespace AuthStackId.AuthStack.Storage;

/// <summary>One admin action recorded against a user — a lock, an unlock, a forced sign-out
/// everywhere, or a single session revoke. ActorId is the admin who did it; UserId is the user it
/// was done to, and the partition this is queried by (the admin User page's activity section).
/// Detail carries the one piece of context each action has (the lock reason, or the revoked
/// session's fingerprint) — null for actions that carry none.</summary>
public sealed record AuditEntry(string UserId, string ActorId, string Action, string? Detail, string CreatedAt);

/// <summary>The admin area's own action log — opt-in storage that comes with AddAdmin, registered
/// the same way IAuthStackStatsStore is. Every lock/unlock/sign-out-everywhere/revoke-session call
/// records here regardless of whether a consuming app also wires its own hooks-based audit trail
/// (see IAuthStackHooks) — this is AuthStack's own history, available to any app without writing a
/// hook, not a replacement for one an app already has.</summary>
public interface IAuthStackAuditStore
{
    /// <summary>Never expected to throw to a caller that must still complete the action it is
    /// logging — see NullAuthStackHooks and IAuthStackStatsStore.IncrementAsync for the same
    /// reasoning. Callers catch and log rather than let a store failure block a lock/unlock/revoke.</summary>
    Task RecordAsync(AuditEntry entry, CancellationToken ct = default);

    /// <summary>Newest-first, up to limit entries for one user.</summary>
    Task<IReadOnlyList<AuditEntry>> GetForUserAsync(string userId, int limit = 50, CancellationToken ct = default);
}
