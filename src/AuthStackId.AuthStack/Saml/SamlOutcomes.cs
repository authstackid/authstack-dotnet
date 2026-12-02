using AuthStackId.AuthStack.Endpoints;

namespace AuthStackId.AuthStack.Saml;

/// <summary>The outcomes of a SAML attempt in the record that aren't error codes the browser is sent back
/// with. A refusal's outcome is its error code.</summary>
internal static class SamlOutcomes
{
    /// <summary>A returning person was signed in.</summary>
    internal const string SignedIn = WebSignInEnd.SignedIn;

    /// <summary>A new person was sent to registration.</summary>
    internal const string Registration = WebSignInEnd.Registration;

    /// <summary>A response nobody asked for, from a tile in the IdP's dashboard, restarted as a sign-in from
    /// the app.</summary>
    internal const string Restarted = "restarted";

    /// <summary>The IdP's metadata couldn't be fetched, so no request went out, or no answer could be
    /// checked. The browser gets <c>provider_error</c>.</summary>
    internal const string MetadataUnavailable = "metadata_unavailable";

    /// <summary>A request with no answer 10 minutes after it went out. Worked out when the record is read.</summary>
    internal const string Unanswered = "unanswered";

    /// <summary>A request younger than 10 minutes with no answer yet. Worked out when the record is read.</summary>
    internal const string Pending = "pending";

    /// <summary>How long a request waits for its answer: the stored request's lifetime.</summary>
    internal static readonly TimeSpan AnswerWindow = TimeSpan.FromMinutes(10);
}
