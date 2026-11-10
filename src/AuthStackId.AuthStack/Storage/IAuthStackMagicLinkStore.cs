using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage;

/// <summary>Short-lived magic link tokens, and the count of links sent to each address. Ephemeral,
/// like states and passkey challenges: registered by the same calls.</summary>
public interface IAuthStackMagicLinkStore
{
    /// <summary>Stores a token under its <see cref="MagicLinkToken.TokenHash"/>. The raw token is
    /// never stored: it exists only in the emailed link.</summary>
    Task StoreAsync(MagicLinkToken token);

    /// <summary>Atomically consumes the token — only the first caller gets it. Null if not found,
    /// already consumed, or past its expiry.</summary>
    /// <param name="tokenHash">The SHA-256 hex hash of the raw token in the link.</param>
    Task<MagicLinkToken?> ConsumeAsync(string tokenHash);

    /// <summary>Counts one send to the email, and returns false, counting nothing, when the email has
    /// already had <see cref="SendLimitOptions.MaxSends"/> sends within
    /// <see cref="SendLimitOptions.Window"/>. The window starts at the first send in it. The email
    /// is counted whether or not it has an account.</summary>
    /// <param name="email">Lowercase normalized.</param>
    /// <param name="limit">How many sends the email may have, and in how long.</param>
    Task<bool> TryCountSendAsync(string email, SendLimitOptions limit);
}
