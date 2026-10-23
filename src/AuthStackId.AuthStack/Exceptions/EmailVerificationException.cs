namespace AuthStackId.AuthStack.Exceptions;

/// <summary>
/// Thrown when a provider cannot prove that the email address it would return is verified.
/// </summary>
/// <remarks>
/// <para>
/// This is the refusal at the heart of AuthStack's identity model: an unverified address is an
/// unauthenticated claim about someone else, so a provider that cannot prove one throws rather
/// than returning it.
/// </para>
/// <para>
/// <see cref="Reason"/> is for logs only. The callback maps this to an error code and redirects to
/// the frontend, so a refusal never discloses which claim, tenant or provider check failed.
/// </para>
/// </remarks>
/// <param name="provider">The provider that could not prove the address, e.g. <c>microsoft</c>.</param>
/// <param name="reason">Why the proof failed. Never returned to the client.</param>
/// <param name="userMessage">
/// Set this only when the provider named something the person can actually do about it.
/// <para>
/// Its <em>presence</em> is what the callback reads: it selects the
/// <c>email_unverified_action_required</c> code over <c>email_unverified</c>, which is the
/// difference between a screen that offers a retry and one that only offers the other providers.
/// The text itself does not reach the browser — a message carried in a redirect URL is a way for
/// anyone to put their own words on the application's domain, so authstack-ui holds the wording for
/// each code. The text is still worth writing: it records for the next reader what the person is
/// expected to be able to do, and a host that catches this exception itself can use it.
/// </para>
/// </param>
public sealed class EmailVerificationException(string provider, string reason, string? userMessage = null)
    : Exception($"Provider '{provider}' could not prove the email address is verified: {reason}")
{
    /// <summary>
    /// What the person signing in is told when there is nothing specific they can do. Deliberately
    /// says nothing about which check failed.
    /// </summary>
    /// <remarks>
    /// authstack-ui renders its own copy of this wording for the <c>email_unverified</c> code,
    /// because the text never crosses the redirect. The two are kept in step through
    /// <c>spec/openapi.yaml</c> in the authstack repo, which carries the canonical wording alongside the code.
    /// </remarks>
    public const string DefaultUserMessage =
        "Seems we are not able to verify your email. Try a different provider or email identity.";

    /// <summary>The provider that could not prove the address.</summary>
    public string Provider { get; } = provider;

    /// <summary>Why the proof failed. For logs only — never returned to the client.</summary>
    public string Reason { get; } = reason;

    /// <summary>A message safe to return to the client, or null to use the generic one.</summary>
    public string? UserMessage { get; } = userMessage;
}
