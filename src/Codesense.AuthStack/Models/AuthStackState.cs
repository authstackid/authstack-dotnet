namespace Codesense.AuthStack.Models;

/// <summary>Transient record used by the extension OAuth flow to bridge the browser
/// callback back to the polling extension client.</summary>
public class AuthStackState
{
    public string StateToken { get; set; } = string.Empty;
    public string? UserId { get; set; }
    public string? RefreshToken { get; set; }

    /// <summary>ISO-8601 formatted expiration time (matches AuthStackSession.ExpiresAt format for consistency).
    /// The expiry time is computed by stores based on their configured TTL policy.</summary>
    public string ExpiresAt { get; set; } = string.Empty;

    /// <summary>Unix timestamp (seconds) when this auth state expires.
    /// This is a store implementation detail (required by DynamoDB TTL) and not intended
    /// for public use. Consuming applications should not access this directly.</summary>
    [System.ComponentModel.EditorBrowsable(System.ComponentModel.EditorBrowsableState.Never)]
    public long Ttl { get; set; }

    public string CreatedAt { get; set; } = string.Empty;
}
