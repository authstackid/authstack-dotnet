namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

internal class UserRow
{
    public string UserId { get; set; } = "";
    public string Email { get; set; } = "";
    public string Name { get; set; } = "";
    public string CreatedAt { get; set; } = "";
    public string LastLoginAt { get; set; } = "";

    public string? LockedAt { get; set; }
    public string? LockedBy { get; set; }
    public string? LockReason { get; set; }

    /// <summary>JSON map of provider name to the provider identity that last proved this address.
    /// Null when the user has never signed in through a provider.</summary>
    public string? Identities { get; set; }
}
