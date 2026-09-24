namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

internal class JtiNonceRow
{
    public string Jti { get; set; } = "";
    public long ExpiresAt { get; set; }
}
