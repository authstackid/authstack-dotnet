namespace AuthStackId.AuthStack.Models;

public class AuthStackUser
{
    public string UserId { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string CreatedAt { get; set; } = string.Empty;
    public string LastLoginAt { get; set; } = string.Empty;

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
