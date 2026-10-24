using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.InMemory;

namespace AuthStackId.AuthStack.Tests.Storage;

public class InMemoryPasskeyStoreTests : PasskeyStoreContract
{
    protected override IAuthStackChallengeStore Challenges { get; } = new InMemoryChallengeStore();
    protected override IAuthStackCredentialStore Credentials { get; } = new InMemoryCredentialStore();
}
