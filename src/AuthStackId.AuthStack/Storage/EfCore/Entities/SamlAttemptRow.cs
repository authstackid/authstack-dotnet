namespace AuthStackId.AuthStack.Storage.EfCore.Entities;

/// <summary>One slot of a SAML provider's ring of attempts, keyed by (Provider, Slot). The attempt is
/// kept whole as JSON in Data; AttemptId and Answered are columns of their own because the answer's
/// conditional update reads them.</summary>
internal class SamlAttemptRow
{
    public string Provider  { get; set; } = string.Empty;
    public int    Slot      { get; set; }
    public string AttemptId { get; set; } = string.Empty;
    public bool   Answered  { get; set; }
    public string Data      { get; set; } = string.Empty;
}
