using System.Collections.Concurrent;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage.InMemory;

internal class InMemoryChallengeStore : IAuthStackChallengeStore
{
    private readonly ConcurrentDictionary<string, PasskeyChallenge> _challenges = new();

    public Task CreateAsync(PasskeyChallenge challenge)
    {
        _challenges[challenge.ChallengeId] = challenge;
        return Task.CompletedTask;
    }

    public Task<PasskeyChallenge?> ConsumeAsync(string challengeId)
    {
        // TryRemove is atomic: only the first caller gets the challenge.
        if (!_challenges.TryRemove(challengeId, out var challenge))
            return Task.FromResult<PasskeyChallenge?>(null);

        if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() > challenge.Ttl)
            return Task.FromResult<PasskeyChallenge?>(null);

        return Task.FromResult<PasskeyChallenge?>(challenge);
    }
}
