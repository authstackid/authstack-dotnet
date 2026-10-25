using System.Collections.Concurrent;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage.InMemory;

internal class InMemoryMagicLinkStore : IAuthStackMagicLinkStore
{
    private readonly ConcurrentDictionary<string, MagicLinkToken> _tokens = new();
    private readonly Dictionary<string, SendWindow> _sends = new();
    private readonly object _sendsLock = new();

    public Task StoreAsync(MagicLinkToken token)
    {
        _tokens[token.TokenHash] = token;
        return Task.CompletedTask;
    }

    public Task<MagicLinkToken?> ConsumeAsync(string tokenHash)
    {
        // TryRemove is atomic on ConcurrentDictionary — only the first caller removes the entry.
        // We also enforce TTL here to match the DynamoDB store's expiry-in-condition behaviour.
        if (!_tokens.TryRemove(tokenHash, out var token))
            return Task.FromResult<MagicLinkToken?>(null);

        if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() > token.Ttl)
            return Task.FromResult<MagicLinkToken?>(null);

        return Task.FromResult<MagicLinkToken?>(token);
    }

    public Task<bool> TryCountSendAsync(string email, SendLimitOptions limit)
    {
        var now = DateTimeOffset.UtcNow;
        lock (_sendsLock)
        {
            var inWindow = _sends.TryGetValue(email, out var existing)
                && existing.StartsAt + limit.Window > now;

            if (inWindow && existing!.Sends >= limit.MaxSends)
                return Task.FromResult(false);

            _sends[email] = inWindow
                ? existing! with { Sends = existing.Sends + 1 }
                : new SendWindow(now, 1);
            return Task.FromResult(true);
        }
    }

    private sealed record SendWindow(DateTimeOffset StartsAt, int Sends);
}
