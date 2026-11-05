namespace AuthStackId.AuthStack.Services;

/// <summary>What a browser extension sent to <c>/oauth/ext-connect</c>, carried in the signed state
/// token to the callback.</summary>
/// <param name="Challenge">The S256 challenge of the extension's PKCE code verifier (RFC 7636): 43
/// base64url characters. Binds the result to whoever holds the verifier.</param>
/// <param name="RedirectUri">The extension's redirect URI, one of
/// <see cref="Configuration.AuthStackOptions.ExtensionRedirectUris"/>. The result goes only here.</param>
public sealed record ExtensionRequest(string Challenge, string RedirectUri);
