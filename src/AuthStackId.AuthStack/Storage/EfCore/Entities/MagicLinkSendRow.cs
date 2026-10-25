namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

internal class MagicLinkSendRow
{
    public string Email { get; set; } = "";
    public int Sends { get; set; }
    public long WindowStartsAt { get; set; }
    public long ExpiresAt { get; set; }
}
