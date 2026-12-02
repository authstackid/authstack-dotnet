using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage;

/// <summary>Persistence for the short-lived state of a redirect-based sign-in, in five kinds kept
/// apart: the PKCE verifier of a sign-in sent to a provider, a SAML request sent to an IdP, a completed
/// sign-in waiting for <c>/exchange</c>, the same for a browser extension, and a new person's
/// registration waiting for <c>/register</c>. Also the ids of the state tokens the callback has spent.</summary>
/// <remarks>
/// <para>
/// Every key is one the server made. A key saved as one kind is never found as another: a verifier is not
/// a sign-in, an extension's sign-in is not the web flow's, and a registration is neither, whatever key a
/// caller names.
/// </para>
/// <para>
/// Each value lives 10 minutes and is not handed out after that, however late the store deletes it. The
/// <c>Take</c> operations read and delete in one atomic step: the call that removes a value gets it,
/// and every other call for the same key gets null. A read followed by a delete is not that: two
/// requests can both read before either deletes.
/// </para>
/// </remarks>
public interface IAuthStackStateStore
{
    /// <summary>Keeps the PKCE code verifier of a sign-in sent to a provider until the callback takes it.</summary>
    /// <param name="stateId">The id of the sign-in's state token.</param>
    Task SaveCodeVerifierAsync(string stateId, string codeVerifier);

    /// <summary>Takes the code verifier kept under a state token's id, atomically: null when it is
    /// unknown, expired or already taken.</summary>
    Task<string?> TakeCodeVerifierAsync(string stateId);

    /// <summary>Keeps a SAML request sent to an IdP until the callback takes it.</summary>
    /// <param name="requestId">The AuthnRequest's id, which the IdP's response names in
    /// <c>InResponseTo</c>.</param>
    Task SaveSamlRequestAsync(string requestId, PendingSamlRequest request);

    /// <summary>Takes the SAML request kept under an AuthnRequest's id, atomically: of two responses to
    /// one request, only one finds it. Null when it is unknown, expired or already taken.</summary>
    Task<PendingSamlRequest?> TakeSamlRequestAsync(string requestId);

    /// <summary>Marks a state token's id as spent, atomically. True on first use, false when it was seen
    /// already, which is a replay. Kept for the 5 minutes the state token is valid.</summary>
    Task<bool> TryMarkStateJtiConsumedAsync(string jti);

    /// <summary>Keeps a sign-in the callback completed until the frontend redeems it at <c>/exchange</c>.</summary>
    /// <param name="key">The nonce the frontend holds.</param>
    Task SaveSignInAsync(string key, CompletedSignIn signIn);

    /// <summary>Takes a completed sign-in, atomically: of two requests with the same nonce, only one is
    /// handed tokens. Null when it is unknown, expired or already taken.</summary>
    Task<CompletedSignIn?> TakeSignInAsync(string key);

    /// <summary>Keeps a sign-in the callback completed for a browser extension until the extension redeems
    /// it at <c>/exchange</c> with its PKCE verifier. A kind of its own, so that the key, which anyone with
    /// the nonce and the challenge can work out, is never taken for a web sign-in's nonce.</summary>
    /// <param name="key">Derived from the nonce sent to the extension and its challenge.</param>
    Task SaveExtensionSignInAsync(string key, CompletedSignIn signIn);

    /// <summary>Takes an extension's completed sign-in, atomically, as <see cref="TakeSignInAsync"/> does.</summary>
    Task<CompletedSignIn?> TakeExtensionSignInAsync(string key);

    /// <summary>Keeps a new person's registration until they confirm it at <c>/register</c>.</summary>
    /// <param name="key">A key derived from the nonce and the secret in the browser's registration
    /// cookie, so only that browser names it.</param>
    Task SaveRegistrationAsync(string key, PendingRegistration registration);

    /// <summary>Reads a pending registration and leaves it in place: <c>/exchange</c> answers with it
    /// before <c>/register</c> takes it. Null when it is unknown, expired or taken.</summary>
    Task<PendingRegistration?> GetRegistrationAsync(string key);

    /// <summary>Records that <c>/exchange</c> has answered with the registration's address and name, so
    /// later reads carry <see cref="PendingRegistration.IsEmailRevealed"/>. Does nothing for a key that
    /// names no registration.</summary>
    Task MarkEmailRevealedAsync(string key);

    /// <summary>Takes a pending registration, atomically: two confirmations of it make one account.
    /// Null when it is unknown, expired or already taken.</summary>
    Task<PendingRegistration?> TakeRegistrationAsync(string key);
}
