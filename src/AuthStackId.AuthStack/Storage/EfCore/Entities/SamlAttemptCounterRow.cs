namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

/// <summary>How many attempts a SAML provider has started: the next one goes in slot Counter modulo
/// the ring's size.</summary>
internal class SamlAttemptCounterRow
{
    public string Provider { get; set; } = string.Empty;
    public long   Counter  { get; set; }
}
