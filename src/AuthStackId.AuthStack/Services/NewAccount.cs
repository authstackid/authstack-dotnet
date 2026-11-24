namespace AuthStackId.AuthStack.Services;

/// <summary>The account a sign-in makes when the address it proved has none yet
/// (<see cref="SignInService.FindOrCreateAsync"/>).</summary>
/// <param name="Name">The display name: the provider's or the one the person typed, or the address for a
/// method that has no name to give.</param>
/// <param name="JoinIfMadeMeanwhile">What happens when another sign-in makes the address's account between
/// the lookup and the create: true signs in to that account, false refuses as a conflict, as
/// <c>/register</c> does.</param>
internal sealed record NewAccount(string Name, bool JoinIfMadeMeanwhile = true);
