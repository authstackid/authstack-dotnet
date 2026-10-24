namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

internal class PasskeyEmailCodeRow
{
    public string Email { get; set; } = "";
    public string CodeHash { get; set; } = "";
    public int Attempts { get; set; }
    public int Sends { get; set; }
    public long WindowStartsAt { get; set; }
    public long ExpiresAt { get; set; }
}
