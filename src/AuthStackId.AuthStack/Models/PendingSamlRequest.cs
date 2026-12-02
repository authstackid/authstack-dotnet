namespace AuthStackId.AuthStack.Models;

/// <summary>A SAML sign-in sent to an IdP, kept under its AuthnRequest's id until the IdP's response
/// names it in <c>InResponseTo</c> at the callback.</summary>
/// <param name="Provider">The SAML provider id the request went to. A response for this request
/// that arrives at another provider's callback is refused.</param>
/// <param name="CsrfHash">The SHA-256, in hex, of the token in the CSRF cookie the request set in the
/// browser that started it. The token itself is never stored.</param>
public sealed record PendingSamlRequest(string Provider, string CsrfHash);
