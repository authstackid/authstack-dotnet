namespace AuthStackId.AuthStack.Models;

/// <summary>
/// The provider account that last proved a user's email address, recorded once per provider.
/// </summary>
/// <remarks>
/// Evidence, not identity. The email address remains the user's identity and the only lookup key;
/// this exists so that a verified address arriving backed by a <em>different</em> provider account
/// than last time can be detected. That is either someone who deleted and recreated their account
/// at the provider, or an address that has changed hands — nothing can tell those apart
/// automatically, so it is detection rather than prevention.
/// </remarks>
public sealed class ProviderIdentity
{
    /// <summary>
    /// The provider's own stable user id: Google <c>sub</c>, Microsoft <c>oid</c>, GitHub's numeric
    /// <c>id</c>.
    /// </summary>
    /// <remarks>
    /// Never the email address, which would be compared against itself and prove nothing. Microsoft
    /// uses <c>oid</c> rather than <c>sub</c> because <c>sub</c> is pairwise per application, so
    /// re-registering the app would change it for every user at once.
    /// </remarks>
    public string Subject { get; set; } = string.Empty;

    /// <summary>ISO-8601 of the first sign-in that recorded this subject.</summary>
    public string FirstSeenAt { get; set; } = string.Empty;

    /// <summary>ISO-8601 of the most recent sign-in with this subject.</summary>
    public string LastSeenAt { get; set; } = string.Empty;
}
