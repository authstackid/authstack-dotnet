using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.InMemory;

namespace AuthStackId.AuthStack.Tests.Storage;

public class InMemoryMagicLinkSendTests : MagicLinkSendContract
{
    internal override IAuthStackMagicLinkStore Store { get; } = new InMemoryMagicLinkStore();
}
