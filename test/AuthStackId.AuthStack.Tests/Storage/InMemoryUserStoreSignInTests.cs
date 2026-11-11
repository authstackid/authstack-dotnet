using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.InMemory;

namespace AuthStackId.AuthStack.Tests.Storage;

public class InMemoryUserStoreSignInTests : UserStoreSignInContract
{
    protected override IAuthStackUserStore Users { get; } = new InMemoryUserStore();
}
