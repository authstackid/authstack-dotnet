using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage;

/// <summary>Short-lived passkey state: WebAuthn challenges, and the 6-digit codes that prove an
/// email at sign-up. Ephemeral, like states and magic-link tokens: registered by the same calls.</summary>
public interface IAuthStackChallengeStore
{
    Task CreateAsync(PasskeyChallenge challenge);

    /// <summary>Atomically consumes the challenge — only the first caller gets it. Null if not
    /// found, already consumed, or past its expiry.</summary>
    Task<PasskeyChallenge?> ConsumeAsync(string challengeId);

    /// <summary>Stores a new code for the email, replacing any earlier one and resetting its wrong
    /// tries. Returns false and stores nothing when the email has already had
    /// <see cref="SendLimitOptions.MaxSends"/> codes within <see cref="SendLimitOptions.Window"/>.</summary>
    /// <param name="email">Lowercase normalized.</param>
    /// <param name="codeHash">A keyed hash of the code — the code itself is never stored.</param>
    /// <param name="limit">How many codes the email may be sent, and in how long.</param>
    Task<bool> PutEmailCodeAsync(string email, string codeHash, DateTimeOffset expiresAt, SendLimitOptions limit);

    /// <summary>Consumes the email's code when <paramref name="codeHash"/> matches it, and returns
    /// false otherwise. Only one caller gets true for a code. A guess is checked only once it has
    /// taken one of the code's <see cref="PasskeyEmailCodeLimits.MaxAttempts"/> tries, and a try is
    /// taken only while the code exists, is unexpired and has a try left, so no more than
    /// MaxAttempts guesses are ever checked, however many arrive together. A store that checks the
    /// guess first and counts a miss afterwards lets such a burst through.</summary>
    Task<bool> ConsumeEmailCodeAsync(string email, string codeHash);
}

/// <summary>The limit every <see cref="IAuthStackChallengeStore"/> applies to guessing an email
/// code. A 6-digit code is guessable, so two bounds matter: at most MaxAttempts guesses per code,
/// which is fixed, and the number of codes sent per window, which is
/// <see cref="PasskeyOptions.CodeSendLimit"/>.</summary>
public static class PasskeyEmailCodeLimits
{
    public const int MaxAttempts = 5;
}
