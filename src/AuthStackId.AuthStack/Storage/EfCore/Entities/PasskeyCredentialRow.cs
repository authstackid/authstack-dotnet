namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

internal class PasskeyCredentialRow
{
    public string CredentialId { get; set; } = "";
    public string UserId { get; set; } = "";
    public string PublicKey { get; set; } = "";
    public string Aaguid { get; set; } = "";
    public string DeviceName { get; set; } = "";
    public long SignCount { get; set; }
    public string CreatedAt { get; set; } = "";
    public string LastUsedAt { get; set; } = "";
}
