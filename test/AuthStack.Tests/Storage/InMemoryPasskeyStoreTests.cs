using AuthStack.Storage;
using AuthStack.Storage.InMemory;

namespace AuthStack.Tests.Storage;

public class InMemoryPasskeyStoreTests : PasskeyStoreContract
{
    protected override IAuthStackChallengeStore Challenges { get; } = new InMemoryChallengeStore();
    protected override IAuthStackCredentialStore Credentials { get; } = new InMemoryCredentialStore();
}
