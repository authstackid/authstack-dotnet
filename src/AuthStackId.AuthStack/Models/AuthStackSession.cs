namespace AuthStackId.AuthStack.Models;

public class AuthStackSession
{
    /// <summary>Opaque random ID stored in the cookie.</summary>
    public string SessionId { get; set; } = string.Empty;
    /// <summary>True when this session has been consumed by rotation. Kept briefly so /refresh
    /// can detect reuse of the old cookie and cascade-revoke the user's live sessions.</summary>
    public bool IsRotated { get; set; }
    public string UserId { get; set; } = string.Empty;
    public string Provider { get; set; } = string.Empty;
    public string ExpiresAt { get; set; } = string.Empty;
    public string CreatedAt { get; set; } = string.Empty;
    /// <summary>ISO-8601 timestamp of the original sign-in. Carried through every rotation so
    /// the absolute session cap can be enforced regardless of how many times the session has been refreshed.</summary>
    public string LoginAt { get; set; } = string.Empty;
}
