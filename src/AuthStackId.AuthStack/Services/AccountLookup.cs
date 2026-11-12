namespace AuthStackId.AuthStack.Services;

/// <summary>What <see cref="SignInService"/> found: the account to sign in to, or why there is none.</summary>
/// <param name="Account">The account, or null when the sign-in is refused.</param>
/// <param name="Refusal">Why, when <paramref name="Account"/> is null.</param>
internal readonly record struct AccountLookup(SignInAccount? Account, SignInRefusal Refusal);
