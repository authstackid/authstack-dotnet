namespace AuthStackId.AuthStack.Models;

public class AuthStackUser
{
    public string UserId { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string CreatedAt { get; set; } = string.Empty;
    public string LastLoginAt { get; set; } = string.Empty;

    /// <summary>
    /// When this user was locked, or null if they are not. Set together with <see cref="LockedBy"/>
    /// and <see cref="LockReason"/> by <see cref="Services.IAuthStackUserAdmin"/> — never by a
    /// sign-in path, which only reads it to refuse a locked user.
    /// </summary>
    /// <remarks>
    /// Recovery if every admin ends up locked: clear this field (and <see cref="LockedBy"/>/
    /// <see cref="LockReason"/>) directly on the user row. No CLI command for this exists today.
    /// </remarks>
    public string? LockedAt { get; set; }

    /// <summary>The acting user's id, or null if not locked.</summary>
    public string? LockedBy { get; set; }

    /// <summary>Short, free text. Shown to admins only — a locked user sees a generic message.</summary>
    public string? LockReason { get; set; }

    /// <summary>
    /// The provider account that last proved this user's address, keyed by provider name
    /// (<c>google</c>, <c>microsoft</c>, <c>github</c>).
    /// </summary>
    /// <remarks>
    /// Evidence only — <see cref="Email"/> stays the identity and the lookup key. Bounded by the
    /// number of configured providers. Empty is normal and not an anomaly: a user created through
    /// magic link has no provider identity at all, and every user has an empty map before their
    /// first provider sign-in after this was introduced.
    /// </remarks>
    public Dictionary<string, ProviderIdentity> Identities { get; set; } = [];
}
