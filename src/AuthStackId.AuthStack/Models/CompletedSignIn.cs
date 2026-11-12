namespace AuthStackId.AuthStack.Models;

/// <summary>A sign-in the OAuth callback completed, kept until its client redeems the nonce at
/// <c>/exchange</c>: the frontend in the web flow, the extension in the extension flow.</summary>
/// <param name="UserId">The account signed in to.</param>
/// <param name="SessionId">The session made for it, which <c>/exchange</c> puts in the refresh cookie.
/// Never the raw refresh token: that is kept only in the session store.</param>
/// <param name="RedirectUrl">Where <see cref="Hooks.IAuthStackHooks.OnSignedInAsync"/> sends the person,
/// once checked, or null for the frontend's own destination.</param>
public sealed record CompletedSignIn(string UserId, string SessionId, string? RedirectUrl);
