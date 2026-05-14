using Codesense.AuthStack.Hooks;
using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Tests.TestSupport;

public class TestAuthHooks : IAuthStackHooks
{
    public List<(AuthStackIdentity Identity, string Provider, bool IsNew)> SignInCalls { get; } = [];
    public List<(string UserId, string Provider)> LogoutCalls { get; } = [];

    public Task<AuthStackResult> OnSignedInAsync(AuthStackIdentity identity, string provider, bool isNew)
    {
        SignInCalls.Add((identity, provider, isNew));
        return Task.FromResult(AuthStackResult.Default());
    }

    public Task OnSignedOutAsync(string userId, string provider)
    {
        LogoutCalls.Add((userId, provider));
        return Task.CompletedTask;
    }
}
