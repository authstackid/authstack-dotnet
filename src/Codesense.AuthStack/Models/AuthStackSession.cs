namespace Codesense.AuthStack.Models;

public class AuthStackSession
{
    /// <summary>Opaque random ID stored in the cookie. Never equals RefreshToken.</summary>
    public string SessionId { get; set; } = string.Empty;
    /// <summary>Server-side credential. Never exposed to the client.</summary>
    public string RefreshToken { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
    public string Provider { get; set; } = string.Empty;
    public string ExpiresAt { get; set; } = string.Empty;
    public string CreatedAt { get; set; } = string.Empty;
}
