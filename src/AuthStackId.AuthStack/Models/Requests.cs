namespace AuthStackId.AuthStack.Models;

/// <summary>Request model for the /register endpoint.</summary>
public record RegisterRequest(string State, string Name);

/// <summary>Request model for the /magic-link/request endpoint.</summary>
public record MagicLinkRequestBody(string Email);

/// <summary>Request model for /magic-link/verify: the token the page behind the email's link read from
/// its URL fragment. It is in the body, not a query string, so no request log carries it.</summary>
public record MagicLinkVerifyRequest(string? Token);

/// <summary>Request model for /exchange: the nonce a sign-in ended with, and for an extension the PKCE
/// code verifier it started the sign-in with. Both are in the body, not a query string, so no request
/// log carries them.</summary>
public record ExchangeRequest(string? State, string? Verifier);

/// <summary>Request model for /passkey/register/code.</summary>
public record PasskeyCodeRequest(string? Email);

/// <summary>Request model for /passkey/register/begin: an email with its code, or neither for the
/// signed-in user.</summary>
public record PasskeyRegisterBeginRequest(string? Email, string? Code);

/// <summary>Request model for /passkey/register/complete.</summary>
public record PasskeyRegisterCompleteRequest(string ChallengeId, Fido2NetLib.AuthenticatorAttestationRawResponse Credential);

/// <summary>Request model for /passkey/login/complete.</summary>
public record PasskeyLoginCompleteRequest(string ChallengeId, Fido2NetLib.AuthenticatorAssertionRawResponse Credential);

/// <summary>Request model for renaming a passkey at /passkey/devices/{credentialId}.</summary>
public record PasskeyRenameRequest(string? Name);
