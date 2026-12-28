using AuthStack.Storage;
using AuthStack.Storage.InMemory;

namespace AuthStack.Tests.Storage;

public class InMemoryUserStoreSignInTests : UserStoreSignInContract
{
    protected override IAuthStackUserStore Users { get; } = new InMemoryUserStore();
}
