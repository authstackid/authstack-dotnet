namespace AuthStackId.AuthStack.Models;

/// <summary>A single-use WebAuthn challenge, held from begin to complete.</summary>
public class PasskeyChallenge
{
    /// <summary>Opaque random ID the client sends back with the signed response.</summary>
    public string ChallengeId { get; set; } = string.Empty;
    /// <summary>32 random bytes, base64url.</summary>
    public string Challenge { get; set; } = string.Empty;
    /// <summary>The signed-in user a registration is for — and the user handle the new passkey
    /// carries. Null at sign-in, where the user isn't known until the assertion arrives.</summary>
    public string? UserId { get; set; }
    public string ExpiresAt { get; set; } = string.Empty;
    /// <summary>Unix epoch seconds — DynamoDB TTL attribute and app-level expiry.</summary>
    public long Ttl { get; set; }
}
