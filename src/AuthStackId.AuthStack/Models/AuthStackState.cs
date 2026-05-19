namespace AuthStackId.AuthStack.Models;

/// <summary>Transient record used by the extension OAuth flow to bridge the browser
/// callback back to the polling extension client.</summary>
public class AuthStackState
{
    public string StateToken { get; set; } = string.Empty;
    public string? UserId { get; set; }
    /// <summary>Opaque session ID to place in the cookie once the auth flow completes.
    /// Never the raw refresh token — that is stored only in the session table.</summary>
    public string? SessionId { get; set; }

    /// <summary>Set when a new user has verified via OAuth but not yet registered.
    /// Null for extension-flow polling states and completed sign-in states.</summary>
    public string? Email { get; set; }
    public string? Name { get; set; }
    public string? Provider { get; set; }

    /// <summary>Optional redirect URL returned by <see cref="Hooks.IAuthStackHooks.OnSignedInAsync"/>.
    /// When set, /exchange includes it in the response so authstack-ui can navigate there.</summary>
    public string? RedirectUrl { get; set; }

    /// <summary>True once /exchange has returned email+name for a registration_required state.
    /// Subsequent calls return the status flag only — no PII — to limit the exposure window from
    /// 10 minutes (state TTL) to a single reveal.</summary>
    public bool IsEmailRevealed { get; set; }

    /// <summary>ISO-8601 formatted expiration time (matches AuthStackSession.ExpiresAt format for consistency).
    /// The expiry time is computed by stores based on their configured TTL policy.</summary>
    public string ExpiresAt { get; set; } = string.Empty;

    /// <summary>Unix timestamp (seconds) when this auth state expires.
    /// This is a store implementation detail (required by DynamoDB TTL) and not intended
    /// for public use. Consuming applications should not access this directly.</summary>
    [System.ComponentModel.EditorBrowsable(System.ComponentModel.EditorBrowsableState.Never)]
    public long Ttl { get; set; }

    /// <summary>PKCE code_verifier generated at login time and stored here so /callback can
    /// pass it to ExchangeCodeAsync for S256 challenge verification (RFC 7636).</summary>
    public string? CodeVerifier { get; set; }

    public string CreatedAt { get; set; } = string.Empty;
}
