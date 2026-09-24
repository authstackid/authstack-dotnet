namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

internal class MagicLinkTokenRow
{
    public string TokenHash { get; set; } = "";
    public string Email { get; set; } = "";
    public long ExpiresAt { get; set; }
}
