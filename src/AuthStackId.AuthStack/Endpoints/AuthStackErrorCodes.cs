namespace AuthStackId.AuthStack.Endpoints;

/// <summary>
/// The codes every AuthStack endpoint reports a failure with: in an error body, or for the
/// endpoints a browser navigates to, as <c>?error=</c> on a redirect.
/// </summary>
/// <remarks>
/// <para>
/// <c>/oauth/login</c>, <c>/oauth/callback</c> and <c>/magic-link/verify</c> are reached by a
/// top-level browser navigation, so they cannot answer with a body anyone will read: JSON renders
/// as raw text on the API origin, with no frontend code loaded and none able to load. Every failure
/// there therefore redirects to the frontend callback route carrying <c>?error=</c> one of these,
/// and authstack-ui holds the wording.
/// </para>
/// <para>
/// They are constants rather than literals because each one is written in three places — here, in
/// <c>spec/openapi.yaml</c> in the authstack repo, and in authstack-ui's copy — and a typo in the first would
/// silently produce a code the frontend has no wording for.
/// </para>
/// </remarks>
public static class AuthStackErrorCodes
{
    /// <summary>The state token was missing, malformed, expired, or not signed by us.</summary>
    public const string TokenInvalid = "token_invalid";

    /// <summary>The state token was valid but had already been used. A duplicated callback, or a replay.</summary>
    public const string StateReplayed = "state_replayed";

    /// <summary>The CSRF binding cookie was absent, so this callback cannot be tied to a sign-in
    /// that started in this browser.</summary>
    public const string CsrfMissing = "csrf_missing";

    /// <summary>The CSRF binding cookie did not match the hash in the state token.</summary>
    public const string CsrfInvalid = "csrf_invalid";

    /// <summary>The state token names a provider that is not registered — configuration drift
    /// between issuing the token and returning with it.</summary>
    public const string ProviderUnknown = "provider_unknown";

    /// <summary>The code exchange itself failed: the token endpoint, the id_token validation, or
    /// the provider's own API. Also a provider that came back with an error other than
    /// <c>access_denied</c>, or with no code. Technical, and worth retrying.</summary>
    public const string ProviderError = "provider_error";

    /// <summary>The provider came back with <c>access_denied</c>: the person cancelled there, or
    /// the provider refused.</summary>
    public const string ProviderDenied = "provider_denied";

    /// <summary>A SAML provider's setup doesn't match the app's, on either side: the redirect also
    /// carries <c>reason</c>, one of <see cref="ProviderSetupReasons"/>, naming the check that failed,
    /// for the IT admin testing the setup.</summary>
    public const string ProviderSetupError = "provider_setup_error";

    /// <summary>No SAML provider that is on has the address's domain, so there is no single sign-on for it:
    /// <c>/saml/discover</c> answers it with a 404.</summary>
    public const string SsoNotFound = "sso_not_found";

    /// <summary>The magic link is expired, already used, or unknown. One code for all three.</summary>
    public const string LinkExpired = "link_expired";

    /// <summary>The session was ended: a rotated refresh cookie used again after its grace period,
    /// taken as stolen, or the passkey that signed it in was removed.</summary>
    public const string SessionRevoked = "session_revoked";

    /// <summary>The provider could not prove the email address is verified. Terminal for that
    /// provider — retrying it fails the same way.</summary>
    public const string EmailUnverified = "email_unverified";

    /// <summary>The same refusal, where the provider named something the person can change on
    /// their own account.</summary>
    public const string EmailUnverifiedActionRequired = "email_unverified_action_required";

    /// <summary>The account exists and the identity is proven, but an admin has locked it. Refused
    /// at every sign-in path; see
    /// <see href="https://authstack.id/docs/backend/hooks/#the-lock">the lock</see> in the docs.</summary>
    public const string UserLocked = "user_locked";

    /// <summary>Too many requests for this email in the window. Same answer for every address.</summary>
    public const string RateLimited = "rate_limited";

    /// <summary>The passkey challenge was unknown, expired, already used, or for the other ceremony.
    /// Start again.</summary>
    public const string ChallengeInvalid = "challenge_invalid";

    /// <summary>The authenticator's response did not verify: signature, origin, RP ID, user
    /// verification, or a signature counter that went backwards.</summary>
    public const string PasskeyInvalid = "passkey_invalid";

    /// <summary>The passkey the browser offered is not registered here, or its account is gone —
    /// typically one removed on the server but still on the device.</summary>
    public const string PasskeyUnknown = "passkey_unknown";

    /// <summary>Adding, listing, renaming or removing passkeys needs a signed-in user, and there was
    /// none.</summary>
    public const string SignInRequired = "sign_in_required";

    /// <summary>The passkey to rename or remove doesn't exist, or belongs to another user. One code
    /// for both, so a credential ID learns nothing about whose it is.</summary>
    public const string PasskeyNotFound = "passkey_not_found";

    /// <summary>A passkey name must be 1 to 64 characters, with no control characters.</summary>
    public const string InvalidName = "invalid_name";

    /// <summary>The email gained an account between the provider's callback and the confirmation at
    /// <c>/register</c> — a concurrent sign-up. Start again.</summary>
    public const string RegistrationConflict = "registration_conflict";

    /// <summary>A request parameter is missing or malformed. The message names which.</summary>
    public const string ValidationError = "validation_error";

    /// <summary>The email address isn't one.</summary>
    public const string InvalidEmail = "invalid_email";

    /// <summary>The backend failed, such as an email it could not build. Nothing is wrong with the
    /// request.</summary>
    public const string ServerError = "server_error";
}
