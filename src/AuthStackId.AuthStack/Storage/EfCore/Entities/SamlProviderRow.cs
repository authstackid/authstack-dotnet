namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

/// <summary>One SAML provider added in the admin area, keyed by its id. The provider is kept whole as JSON
/// in Data; Version is a column of its own because the update's condition reads it.</summary>
internal class SamlProviderRow
{
    public string Id      { get; set; } = string.Empty;
    public long   Version { get; set; }
    public string Data    { get; set; } = string.Empty;
}
