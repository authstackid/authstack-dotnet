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

    /// <summary>How the provider proved <see cref="Email"/>, carried from the code exchange to the
    /// user record created at registration.</summary>
    /// <remarks>
    /// Null on extension-flow polling states and completed sign-in states, like <see cref="Email"/>.
    /// Without this the basis would be lost between the callback and registration, and every
    /// first-time user — the whole population the evidence exists for — would have none recorded.
    /// </remarks>
    public EmailVerification? VerifiedBy { get; set; }

    /// <summary>The provider's stable user id for the pending registration, carried alongside
    /// <see cref="VerifiedBy"/> so it reaches <c>AuthStackUser.Identities</c>.</summary>
    public string? Subject { get; set; }

    /// <summary>Optional redirect URL returned by <see cref="Hooks.IAuthStackHooks.OnSignedInAsync"/>.
    /// When set, /exchange includes it in the response so authstack-ui can navigate there.</summary>
    public string? RedirectUrl { get; set; }

    /// <summary>Set when the sign-in this state was waiting for failed, to the reported error code.</summary>
    /// <remarks>
    /// Only the extension flow needs this. Its client polls /exchange against a state token created
    /// before the provider redirect, so without somewhere to record the failure the poll answers
    /// <c>pending</c> until the TTL runs out and the person is told nothing. The web flow needs no
    /// equivalent: its nonce is only created once the exchange has already succeeded, so a failure
    /// there has no state to mark and travels on the redirect instead.
    /// </remarks>
    public string? Error { get; set; }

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
