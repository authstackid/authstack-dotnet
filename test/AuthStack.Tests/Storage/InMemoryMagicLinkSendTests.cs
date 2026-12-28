using AuthStack.Storage;
using AuthStack.Storage.InMemory;

namespace AuthStack.Tests.Storage;

public class InMemoryMagicLinkSendTests : MagicLinkSendContract
{
    internal override IAuthStackMagicLinkStore Store { get; } = new InMemoryMagicLinkStore();
}
