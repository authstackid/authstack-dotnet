using AuthStackId.AuthStack.Storage;

namespace AuthStackId.AuthStack.Saml;

/// <summary>The outcome of reading a SAML response: the assertion, or the error code and, for a setup
/// mistake, the reason the browser is sent back with.</summary>
/// <param name="Assertion">What the response says, when every check passed.</param>
/// <param name="Error">One of <c>AuthStackErrorCodes</c>, when a check failed.</param>
/// <param name="Reason">One of <c>ProviderSetupReasons</c>, for <c>provider_setup_error</c>.</param>
internal sealed record SamlReadResult(SamlAssertion? Assertion, string? Error, string? Reason)
{
    /// <summary>What the response said, for the record of attempts, whether or not its checks passed;
    /// empty for a response that couldn't be read as SAML at all.</summary>
    internal SamlFacts Facts { get; init; } = new();

    internal static SamlReadResult Ok(SamlAssertion assertion) => new(assertion, null, null);

    internal static SamlReadResult Fail(string error, string? reason = null) => new(null, error, reason);
}
