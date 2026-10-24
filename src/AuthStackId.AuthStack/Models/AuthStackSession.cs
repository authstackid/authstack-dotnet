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
    /// <summary>The passkey that signed this session in; null for every other sign-in method. Carried
    /// through every rotation, tombstones included, like <see cref="LoginAt"/>, so removing the passkey
    /// ends the session however many times it has rotated.</summary>
    public string? CredentialId { get; set; }
    /// <summary>Set on a tombstone (IsRotated = true) to the session id that replaced it. Null on a live
    /// session, and null on a tombstone written before this field existed. /refresh follows this to forward
    /// a replayed old cookie to the live session instead of treating every rotation race as theft.</summary>
    public string? SuccessorSessionId { get; set; }
    /// <summary>ISO-8601 timestamp of the rotation that produced this tombstone. Null on a live session.
    /// /refresh only follows SuccessorSessionId within AuthStackOptions.RotationGraceSeconds of this time.</summary>
    public string? RotatedAt { get; set; }
}
