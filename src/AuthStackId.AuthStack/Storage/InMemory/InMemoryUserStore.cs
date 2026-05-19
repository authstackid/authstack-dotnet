using System.Collections.Concurrent;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage.InMemory;

public class InMemoryUserStore : IAuthStackUserStore
{
    private readonly ConcurrentDictionary<string, AuthStackUser> _byId = new();
    private readonly ConcurrentDictionary<string, AuthStackUser> _byEmail = new();

    public Task<AuthStackUser?> GetAsync(string userId) =>
        Task.FromResult(_byId.GetValueOrDefault(userId));

    public Task<AuthStackUser?> GetByEmailAsync(string email) =>
        Task.FromResult(_byEmail.GetValueOrDefault(email.ToLowerInvariant()));

    public Task SaveAsync(AuthStackUser user)
    {
        _byId[user.UserId] = user;
        _byEmail[user.Email.ToLowerInvariant()] = user;
        return Task.CompletedTask;
    }

    public Task<AuthStackUser> CreateAsync(AuthStackUser user)
    {
        var normalizedEmail = user.Email.ToLowerInvariant();
        if (!_byEmail.TryAdd(normalizedEmail, user))
            throw new InvalidOperationException($"A user with email '{normalizedEmail}' already exists.");
        _byId[user.UserId] = user;
        return Task.FromResult(user);
    }
}
