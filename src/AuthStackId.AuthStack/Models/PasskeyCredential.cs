namespace AuthStackId.AuthStack.Models;

/// <summary>One registered passkey: the public half of a key pair whose private half never leaves
/// the user's authenticator. Nothing here is secret.</summary>
public class PasskeyCredential
{
    /// <summary>The WebAuthn credential ID, base64url.</summary>
    public string CredentialId { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
    /// <summary>The COSE public key, base64url, as the authenticator returned it — ES256 or RS256.</summary>
    public string PublicKey { get; set; } = string.Empty;
    /// <summary>The authenticator model, for naming the device only. All zeros is normal: AuthStack
    /// asks for attestation "none".</summary>
    public string Aaguid { get; set; } = string.Empty;
    /// <summary>A label for the device. Empty until the user names it.</summary>
    public string DeviceName { get; set; } = string.Empty;
    /// <summary>The authenticator's signature counter. 0 when it keeps none, as synced passkeys do.</summary>
    public long SignCount { get; set; }
    public string CreatedAt { get; set; } = string.Empty;
    public string LastUsedAt { get; set; } = string.Empty;
}
