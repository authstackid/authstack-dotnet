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
    /// <see cref="PasskeyEmailCodeLimits.MaxSends"/> codes within <see cref="PasskeyEmailCodeLimits.Window"/>.</summary>
    /// <param name="email">Lowercase normalized.</param>
    /// <param name="codeHash">A keyed hash of the code — the code itself is never stored.</param>
    Task<bool> PutEmailCodeAsync(string email, string codeHash, DateTimeOffset expiresAt);

    /// <summary>Atomically consumes the email's code when <paramref name="codeHash"/> matches a live
    /// code with fewer than <see cref="PasskeyEmailCodeLimits.MaxAttempts"/> wrong tries. Otherwise
    /// counts a wrong try against the stored code, if there is one, and returns false.</summary>
    Task<bool> ConsumeEmailCodeAsync(string email, string codeHash);
}

/// <summary>The limits every <see cref="IAuthStackChallengeStore"/> applies to email codes. A
/// 6-digit code is guessable, so both bounds matter: at most MaxAttempts guesses per code, and at
/// most MaxSends codes per Window.</summary>
public static class PasskeyEmailCodeLimits
{
    public const int MaxAttempts = 5;
    public const int MaxSends = 3;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(10);
}
