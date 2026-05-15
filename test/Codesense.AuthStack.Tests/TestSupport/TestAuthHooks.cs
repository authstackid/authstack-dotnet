using Codesense.AuthStack.Hooks;
using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Tests.TestSupport;

public class TestAuthHooks : IAuthStackHooks
{
    public List<(AuthStackIdentity Identity, string Provider, bool IsNew)> SignInCalls { get; } = [];
    public List<(string UserId, string Provider)> LogoutCalls { get; } = [];

    /// <summary>When set, OnSignedOutAsync throws this exception — used to verify logout still
    /// clears the session even when the hook fails.</summary>
    public Exception? ThrowOnSignedOut { get; set; }

    public Task<AuthStackResult> OnSignedInAsync(AuthStackIdentity identity, string provider, bool isNew)
    {
        SignInCalls.Add((identity, provider, isNew));
        return Task.FromResult(AuthStackResult.Default());
    }

    public Task OnSignedOutAsync(string userId, string provider)
    {
        LogoutCalls.Add((userId, provider));
        if (ThrowOnSignedOut is not null)
            throw ThrowOnSignedOut;
        return Task.CompletedTask;
    }
}
