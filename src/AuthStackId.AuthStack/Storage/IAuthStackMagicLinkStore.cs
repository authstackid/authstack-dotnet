using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage;

internal interface IAuthStackMagicLinkStore
{
    Task StoreAsync(MagicLinkToken token);

    // Atomically consumes the token — only the first caller succeeds. Returns the token if it
    // exists and has not expired; null if not found, already consumed, or past its TTL.
    Task<MagicLinkToken?> ConsumeAsync(string tokenHash);

    // Counts one send to the email, and returns false, counting nothing, when the email has already
    // had limit.MaxSends within limit.Window. The window starts at the first send in it. The email
    // is lowercase normalized, and is counted whether or not it has an account.
    Task<bool> TryCountSendAsync(string email, SendLimitOptions limit);
}
