using Codesense.AuthStack.Hooks;
using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Tests.TestSupport;

public class TestAuthHooks : IAuthStackHooks
{
    public List<(AuthStackIdentity AuthStackIdentity, bool IsNew)> SignInCalls { get; } = [];
    public List<(string UserId, string Provider)> LogoutCalls { get; } = [];

    public Task OnSignedInAsync(AuthStackIdentity AuthStackIdentity, bool isNew)
    {
        SignInCalls.Add((AuthStackIdentity, isNew));
        return Task.CompletedTask;
    }

    public Task OnSignedOutAsync(string userId, string provider)
    {
        LogoutCalls.Add((userId, provider));
        return Task.CompletedTask;
    }
}
