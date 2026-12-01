namespace AuthStackId.AuthStack.Endpoints;

/// <summary>
/// The <c>reason</c> a <see cref="AuthStackErrorCodes.ProviderSetupError"/> redirect carries: the check of
/// a SAML response that failed. Written in the contract and in authstack-ui's wording catalog as well.
/// </summary>
/// <remarks>
/// The person who sees it is usually the customer's IT admin trying the setup, who can't read the app's
/// log. Each value names a check, never a value from the assertion: what the app expects is public in
/// its SP metadata anyway, and the log has the expected and received values.
/// </remarks>
public static class ProviderSetupReasons
{
    /// <summary>The assertion's Audience isn't the app's SP entity ID.</summary>
    public const string Audience = "audience";

    /// <summary>The response's Destination or the assertion's Recipient isn't this site's callback URL.</summary>
    public const string Recipient = "recipient";

    /// <summary>The response or assertion was issued by another IdP than the configured one.</summary>
    public const string Issuer = "issuer";

    /// <summary>The response isn't signed, or is signed by a certificate the app doesn't trust or with an
    /// algorithm it refuses.</summary>
    public const string Signature = "signature";

    /// <summary>The assertion is outside its validity window, beyond the clock tolerance.</summary>
    public const string Clock = "clock";

    /// <summary>The response names no address: a transient NameID, no address attribute, or the IdP refused
    /// the NameID format asked for.</summary>
    public const string NameId = "name_id";

    /// <summary>The IdP answered without <c>InResponseTo</c> while a request it was sent was pending: it
    /// ignores the app's requests.</summary>
    public const string Request = "request";
}
