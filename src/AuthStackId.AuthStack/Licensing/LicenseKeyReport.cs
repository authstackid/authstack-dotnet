namespace AuthStackId.AuthStack.Licensing;

/// <summary>The outcome of checking a license key: its status, and the claims it carries once its
/// signature verified.</summary>
/// <param name="Status">What the key amounts to.</param>
/// <param name="Tier"><c>community</c>, <c>professional</c> or <c>enterprise</c>; null when the
/// signature did not verify, since an unverified payload is its author's claim, not a fact.</param>
/// <param name="Expires">When the key stops validating; null on a version-locked Enterprise key,
/// which has no date at all, and when the signature did not verify.</param>
internal sealed record LicenseKeyReport(
    LicenseKeyStatus Status, string? Tier = null, DateTimeOffset? Expires = null)
{
    /// <summary>What to tell whoever runs the app, or null when nothing is wrong. A missing key
    /// is told too: it is the one case where the attribution appears on a site whose owner may not
    /// know why.</summary>
    public string? Warning => Status switch
    {
        LicenseKeyStatus.NoKey =>
            "No license key is set (AuthStack:LicenseKey). AuthStack works fully, and shows its attribution: its responses carry "
            + "X-AuthStack: unregistered, and the sign-in components show the Powered by AuthStack notice. An organization's use in "
            + "production needs a license key, free under the Community license.",
        LicenseKeyStatus.Expired =>
            $"The license key expired on {Expires:yyyy-MM-dd}, so AuthStack shows its attribution. "
            + "Its responses carry X-AuthStack: expired. Generate a new key in the portal.",
        LicenseKeyStatus.VersionMismatch =>
            "The license key was issued for a different major version of AuthStack, so AuthStack works as without a key and shows its attribution. Generate a new key in the portal.",
        LicenseKeyStatus.WrongProduct =>
            "The license key was issued for a different product, so AuthStack works as without a key and shows its attribution.",
        LicenseKeyStatus.UnknownKey =>
            "The license key was signed by a key this build of AuthStack does not trust, so AuthStack works as without a key and shows its attribution.",
        LicenseKeyStatus.BadSignature =>
            "The license key has an invalid signature, so AuthStack works as without a key and shows its attribution.",
        LicenseKeyStatus.Malformed =>
            "The license key is malformed, so AuthStack works as without a key and shows its attribution. Copy it again from the portal, whole.",
        _ => null,
    };
}
