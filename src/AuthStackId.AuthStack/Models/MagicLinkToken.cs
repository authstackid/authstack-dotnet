namespace AuthStackId.AuthStack.Models;

internal class MagicLinkToken
{
    public string TokenHash { get; set; } = string.Empty;
    public string Email     { get; set; } = string.Empty;
    public string ExpiresAt { get; set; } = string.Empty;
    // Unix epoch seconds — used as DynamoDB TTL attribute and for app-level expiry enforcement.
    public long   Ttl       { get; set; }
}
