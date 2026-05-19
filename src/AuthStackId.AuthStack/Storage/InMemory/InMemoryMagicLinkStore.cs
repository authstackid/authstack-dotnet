using System.Collections.Concurrent;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage.InMemory;

internal class InMemoryMagicLinkStore : IAuthStackMagicLinkStore
{
    private readonly ConcurrentDictionary<string, MagicLinkToken> _tokens = new();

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
}
