using System.Globalization;

namespace AuthStackId.AuthStack.Licensing;

/// <summary>The outcome of checking a license key: its status, and the claims it carries once its
/// signature verified.</summary>
/// <param name="Status">What the key amounts to.</param>
/// <param name="Tier"><c>community</c>, <c>professional</c> or <c>enterprise</c>; null when the
/// signature did not verify, since an unverified payload is its author's claim, not a fact.</param>
/// <param name="Expires">When the clock ends the key, its <c>exp</c>; null on a paid key, which the clock
/// never ends, and when the signature did not verify.</param>
/// <param name="Covers">The end of the paid term the key was issued in, its <c>term</c>: it works on every
/// build released by then. Null on a key dated by <c>exp</c>, and when the signature did not verify.</param>
/// <param name="Released">This build's release date, given with <see cref="LicenseKeyStatus.ReleasedAfterTerm"/>
/// so the warning can name it.</param>
internal sealed record LicenseKeyReport(
    LicenseKeyStatus Status,
    string? Tier = null,
    DateTimeOffset? Expires = null,
    DateTimeOffset? Covers = null,
    ReleaseDate? Released = null)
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
            $"The license key expired on {Day(Expires)}, so AuthStack shows its attribution. "
            + "Its responses carry X-AuthStack: expired. Renew the license and copy its new key from the portal.",
        LicenseKeyStatus.ReleasedAfterTerm =>
            $"The license key covers the versions of AuthStack released by {Day(Covers)}, when its paid term ended, and this "
            + $"version was released on {Day(Released?.Start)}, so AuthStack works as without a key and shows its attribution. "
            + "Renew the license and copy its new key from the portal, or use a version released by then.",
        LicenseKeyStatus.VersionMismatch =>
            "The license key was issued for a different major version of AuthStack, so AuthStack works as without a key and shows its attribution. Copy the license's current key from the portal, or use the major version of AuthStack the key was issued for.",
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

    // In one form whatever the server's culture: th-TH, for one, would count the years in its own calendar.
    private static string? Day(DateTimeOffset? at) => at?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
}
