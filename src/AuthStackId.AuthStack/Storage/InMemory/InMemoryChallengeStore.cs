using System.Collections.Concurrent;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage.InMemory;

internal class InMemoryChallengeStore : IAuthStackChallengeStore
{
    private sealed class EmailCode
    {
        public string CodeHash { get; init; } = string.Empty;
        public int Attempts { get; set; }
        public int Sends { get; init; }
        public DateTimeOffset WindowStartsAt { get; init; }
        public DateTimeOffset ExpiresAt { get; init; }
    }

    private readonly ConcurrentDictionary<string, PasskeyChallenge> _challenges = new();
    private readonly Dictionary<string, EmailCode> _codes = new();
    // Codes are read, compared and rewritten as one step, which ConcurrentDictionary alone can't make atomic.
    private readonly Lock _codesLock = new();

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

    public Task<bool> PutEmailCodeAsync(string email, string codeHash, DateTimeOffset expiresAt, SendLimitOptions limit)
    {
        var now = DateTimeOffset.UtcNow;
        lock (_codesLock)
        {
            var inWindow = _codes.TryGetValue(email, out var existing)
                && existing.WindowStartsAt + limit.Window > now;

            if (inWindow && existing!.Sends >= limit.MaxSends)
                return Task.FromResult(false);

            _codes[email] = new EmailCode
            {
                CodeHash = codeHash,
                Sends = inWindow ? existing!.Sends + 1 : 1,
                WindowStartsAt = inWindow ? existing!.WindowStartsAt : now,
                ExpiresAt = expiresAt,
            };
            return Task.FromResult(true);
        }
    }

    public Task<bool> ConsumeEmailCodeAsync(string email, string codeHash)
    {
        lock (_codesLock)
        {
            if (!_codes.TryGetValue(email, out var code))
                return Task.FromResult(false);

            if (code.CodeHash == codeHash
                && code.Attempts < PasskeyEmailCodeLimits.MaxAttempts
                && code.ExpiresAt >= DateTimeOffset.UtcNow)
            {
                _codes.Remove(email);
                return Task.FromResult(true);
            }

            code.Attempts++;
            return Task.FromResult(false);
        }
    }
}
