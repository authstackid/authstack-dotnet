namespace AuthStackId.AuthStack.Saml;

/// <summary>The NameID formats AuthStack tells apart (SAML core, section 8.3).</summary>
internal static class SamlNameIdFormats
{
    internal const string EmailAddress = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    internal const string Persistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
    internal const string Transient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
    internal const string Unspecified = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";

    /// <summary>The format URI for a setting's short name, <c>emailAddress</c> or <c>persistent</c>.</summary>
    internal static string FromSetting(string setting) =>
        setting.Equals("persistent", StringComparison.OrdinalIgnoreCase) ? Persistent : EmailAddress;
}
