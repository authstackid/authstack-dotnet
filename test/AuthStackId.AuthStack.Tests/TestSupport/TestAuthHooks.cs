using AuthStackId.AuthStack.Hooks;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Tests.TestSupport;

public class TestAuthHooks : IAuthStackHooks
{
    public List<(AuthStackUser user, string Provider, bool IsNew)> SignInCalls { get; } = [];
    public List<(string UserId, string Provider)> LogoutCalls { get; } = [];
    public List<(string UserId, string LockedBy, string? Reason)> LockCalls { get; } = [];
    public List<(string UserId, string UnlockedBy)> UnlockCalls { get; } = [];

    /// <summary>When set, OnSignedOutAsync throws this exception — used to verify logout still
    /// clears the session even when the hook fails.</summary>
    public Exception? ThrowOnSignedOut { get; set; }

    public Task<AuthStackResult> OnSignedInAsync(AuthStackUser user, string provider, bool isNew)
    {
        SignInCalls.Add((user, provider, isNew));
        return Task.FromResult(AuthStackResult.Default());
    }

    public Task OnSignedOutAsync(string userId, string provider)
    {
        LogoutCalls.Add((userId, provider));
        if (ThrowOnSignedOut is not null)
            throw ThrowOnSignedOut;
        return Task.CompletedTask;
    }

    public Task OnUserLockedAsync(string userId, string lockedBy, string? reason)
    {
        LockCalls.Add((userId, lockedBy, reason));
        return Task.CompletedTask;
    }

    public Task OnUserUnlockedAsync(string userId, string unlockedBy)
    {
        UnlockCalls.Add((userId, unlockedBy));
        return Task.CompletedTask;
    }
}
