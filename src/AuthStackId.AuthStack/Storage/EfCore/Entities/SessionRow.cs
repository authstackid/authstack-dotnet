namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

internal class SessionRow
{
    public string SessionId { get; set; } = "";
    public string UserId { get; set; } = "";
    public string Provider { get; set; } = "";
    public string LoginAt { get; set; } = "";
    public string? CredentialId { get; set; }
    public long ExpiresAt { get; set; }
    public string CreatedAt { get; set; } = "";
    public bool IsRotated { get; set; }
    public string? SuccessorSessionId { get; set; }
    public string? RotatedAt { get; set; }
}
