namespace AuthStackId.AuthStack.Storage;

/// <summary>The prefix each kind of state is stored under, in the stores that keep all three in one
/// table or keyspace, so a key saved as one kind is never found as another
/// (<see cref="IAuthStackStateStore"/>).</summary>
internal static class StateKeys
{
    /// <summary>A sign-in's PKCE code verifier, under its state token's id.</summary>
    internal const string CodeVerifier = "verifier:";

    /// <summary>A completed sign-in, under the nonce <c>/exchange</c> redeems.</summary>
    internal const string SignIn = "signin:";

    /// <summary>A pending registration, under its browser-bound key.</summary>
    internal const string Registration = "registration:";
}
