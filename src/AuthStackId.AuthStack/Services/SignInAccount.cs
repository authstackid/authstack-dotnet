using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Services;

/// <summary>An account a sign-in may go to: found or made, and not locked. Endpoints get one from
/// <see cref="SignInService"/>, which makes it only once its checks pass, and never make one themselves:
/// that is what keeps a session from being made for an account that skipped them.</summary>
/// <param name="User">The account.</param>
/// <param name="IsNew">Whether this sign-in made it.</param>
/// <param name="Provider">The provider id the sign-in is recorded under.</param>
/// <param name="Subject">The provider's own id for the person, or null for a method that has none.</param>
internal sealed record SignInAccount(AuthStackUser User, bool IsNew, string Provider, string? Subject);
