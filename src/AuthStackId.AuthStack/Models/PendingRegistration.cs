using AuthStackId.AuthStack.Providers;

namespace AuthStackId.AuthStack.Models;

/// <summary>A new person a provider vouched for at the OAuth callback, kept until they confirm their
/// account at <c>/register</c>.</summary>
/// <param name="Provider">The provider id the sign-in came through.</param>
/// <param name="Identity">What the provider proved: the address, the name it gave, how it verified the
/// address, and its own id for the person. Kept whole, so a field added to it later cannot be lost
/// between the callback and registration.</param>
/// <param name="IsEmailRevealed">True once <c>/exchange</c> has answered with the address and name. Later
/// answers carry the status alone, so the address is handed out once rather than for the registration's
/// whole lifetime.</param>
public sealed record PendingRegistration(string Provider, AuthStackUserInfo Identity, bool IsEmailRevealed = false);
