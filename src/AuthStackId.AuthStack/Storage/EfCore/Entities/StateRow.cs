namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

internal class StateRow
{
    public string StateToken { get; set; } = "";
    public string? UserId { get; set; }
    public string? SessionId { get; set; }
    public string? Email { get; set; }
    public string? Name { get; set; }
    public string? Provider { get; set; }
    public string? Subject { get; set; }

    /// <summary>The <c>EmailVerification</c> name. Stored as its name rather than its ordinal so
    /// reordering the enum cannot change the meaning of a row already written.</summary>
    public string? VerifiedBy { get; set; }
    public string? RedirectUrl { get; set; }

    /// <summary>The reported error code when the sign-in this state was waiting for failed.</summary>
    public string? Error { get; set; }
    public string? CodeVerifier { get; set; }
    public bool IsEmailRevealed { get; set; }
    public long ExpiresAt { get; set; }
    public string CreatedAt { get; set; } = "";
}
