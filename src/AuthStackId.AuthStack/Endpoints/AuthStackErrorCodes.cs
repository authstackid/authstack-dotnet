namespace AuthStackId.AuthStack.Endpoints;

/// <summary>
/// The codes <c>/oauth/callback</c> reports a failed sign-in with.
/// </summary>
/// <remarks>
/// <para>
/// The callback is reached by a top-level browser navigation from the identity provider, so it
/// cannot answer with a body anyone will read: JSON renders as raw text on the API origin, with no
/// frontend code loaded and none able to load. Every failure therefore redirects to the frontend
/// callback route carrying <c>?error=</c> one of these, and authstack-ui holds the wording.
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
    /// the provider's own API. Technical, and worth retrying.</summary>
    public const string ProviderError = "provider_error";

    /// <summary>The provider could not prove the email address is verified. Terminal for that
    /// provider — retrying it fails the same way.</summary>
    public const string EmailUnverified = "email_unverified";

    /// <summary>The same refusal, where the provider named something the person can change on
    /// their own account.</summary>
    public const string EmailUnverifiedActionRequired = "email_unverified_action_required";

    /// <summary>The account exists and the identity is proven, but an admin has locked it. Refused
    /// at every sign-in path — see AuthStack-admin.md, "The lock".</summary>
    public const string UserLocked = "user_locked";
}
