using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage;

/// <summary>Short-lived passkey state: the WebAuthn challenges, held from begin to complete.
/// Ephemeral, like states and magic-link tokens: registered by the same calls.</summary>
public interface IAuthStackChallengeStore
{
    Task CreateAsync(PasskeyChallenge challenge);

    /// <summary>Atomically consumes the challenge — only the first caller gets it. Null if not
    /// found, already consumed, or past its expiry.</summary>
    Task<PasskeyChallenge?> ConsumeAsync(string challengeId);
}
