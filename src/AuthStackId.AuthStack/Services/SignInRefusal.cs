namespace AuthStackId.AuthStack.Services;

/// <summary>Why <see cref="SignInService"/> found no account to sign in to.</summary>
internal enum SignInRefusal
{
    /// <summary>The address has no account, and none was to be made.</summary>
    NoAccount,

    /// <summary>The account is locked.</summary>
    UserLocked,

    /// <summary>The address's account is not one this sign-in may join (<see cref="NewAccount"/>).</summary>
    Conflict,
}
