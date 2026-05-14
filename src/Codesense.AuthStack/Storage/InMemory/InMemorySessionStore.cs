using System.Collections.Concurrent;
using Codesense.AuthStack.Configuration;
using Codesense.AuthStack.Models;
using Microsoft.Extensions.Options;

namespace Codesense.AuthStack.Storage.InMemory;

public class InMemorySessionStore(IOptions<AuthStackOptions> options) : IAuthStackSessionStore
{
    private readonly int _refreshTokenDays = options.Value.RefreshTokenDays;
    private readonly ConcurrentDictionary<string, AuthStackSession> _sessions = new();

    public Task<AuthStackSession> CreateAsync(string userId, string sessionId, string refreshToken, string provider)
    {
        var AuthStackSession = new AuthStackSession
        {
            SessionId = sessionId,
            RefreshToken = refreshToken,
            UserId = userId,
            Provider = provider,
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(_refreshTokenDays).ToString("O"),
            CreatedAt = DateTimeOffset.UtcNow.ToString("O")
        };
        _sessions[sessionId] = AuthStackSession;
        return Task.FromResult(AuthStackSession);
    }

    public Task<AuthStackSession?> GetAsync(string sessionId)
    {
        if (!_sessions.TryGetValue(sessionId, out var AuthStackSession))
            return Task.FromResult<AuthStackSession?>(null);

        // Enforce expiry at the store level for consistency with the DynamoDB TTL contract.
        if (DateTimeOffset.TryParse(AuthStackSession.ExpiresAt, out var expiresAt) && expiresAt < DateTimeOffset.UtcNow)
        {
            _sessions.TryRemove(sessionId, out _);
            return Task.FromResult<AuthStackSession?>(null);
        }

        return Task.FromResult<AuthStackSession?>(AuthStackSession);
    }

    public Task DeleteAsync(string sessionId)
    {
        _sessions.TryRemove(sessionId, out _);
        return Task.CompletedTask;
    }
}
