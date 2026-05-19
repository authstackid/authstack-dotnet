using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage;

internal interface IAuthStackMagicLinkStore
{
    Task StoreAsync(MagicLinkToken token);

    // Atomically consumes the token — only the first caller succeeds. Returns the token if it
    // exists and has not expired; null if not found, already consumed, or past its TTL.
    Task<MagicLinkToken?> ConsumeAsync(string tokenHash);
}
