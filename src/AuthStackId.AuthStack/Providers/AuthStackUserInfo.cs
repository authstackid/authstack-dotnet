using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Providers;

/// <summary>
/// The verified identity a provider returns after a successful code exchange.
/// </summary>
/// <remarks>
/// Constructing one asserts that <c>Email</c> has been proven to belong to the person signing in,
/// and <c>VerifiedBy</c> records how. A provider that cannot make that assertion throws
/// <see cref="Exceptions.EmailVerificationException"/> instead of returning a value — there is no
/// third outcome.
/// </remarks>
/// <param name="Email">The verified address. This is the user's identity.</param>
/// <param name="Name">Display name supplied by the provider.</param>
/// <param name="VerifiedBy">How the address was proven.</param>
/// <param name="Subject">
/// The provider's own stable user id — Google <c>sub</c>, Microsoft <c>oid</c>, GitHub's numeric
/// <c>id</c>. Recorded as evidence against address recycling; never used as a lookup key.
/// </param>
public record AuthStackUserInfo(
    string Email,
    string Name,
    EmailVerification VerifiedBy,
    string Subject);
