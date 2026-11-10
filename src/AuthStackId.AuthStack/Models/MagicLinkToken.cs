namespace AuthStackId.AuthStack.Models;

/// <summary>A magic link's token, held from the send until its single use.</summary>
public class MagicLinkToken
{
    /// <summary>SHA-256 hex of the raw token. The raw token is never stored.</summary>
    public string TokenHash { get; set; } = string.Empty;
    /// <summary>The address the link was sent to, lowercase normalized.</summary>
    public string Email { get; set; } = string.Empty;
    /// <summary>ISO-8601 time after which the token no longer works.</summary>
    public string ExpiresAt { get; set; } = string.Empty;

    /// <summary>Unix epoch seconds of <see cref="ExpiresAt"/>: the TTL attribute of a store whose
    /// backend expires rows by one, as DynamoDB does. A store implementation detail, so a store of
    /// your own can use <see cref="ExpiresAt"/> instead.</summary>
    [System.ComponentModel.EditorBrowsable(System.ComponentModel.EditorBrowsableState.Never)]
    public long Ttl { get; set; }
}
