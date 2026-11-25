using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Storage;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>The send counting every IAuthStackMagicLinkStore must share, run against each backend
/// by a subclass that supplies the store.</summary>
public abstract class MagicLinkSendContract
{
    internal abstract IAuthStackMagicLinkStore Store { get; }

    private static SendLimitOptions Limit { get; } = new() { MaxSends = 3, WindowMinutes = 10 };

    [SkippableFact]
    public async Task TryCountSend_AcceptsUpToMaxSendsThenRefuses()
    {
        for (var i = 0; i < Limit.MaxSends; i++)
            Assert.True(await Store.TryCountSendAsync("a@example.com", Limit));

        Assert.False(await Store.TryCountSendAsync("a@example.com", Limit));
        Assert.False(await Store.TryCountSendAsync("a@example.com", Limit));
    }

    [SkippableFact]
    public async Task TryCountSend_IsPerEmail()
    {
        for (var i = 0; i < Limit.MaxSends; i++)
            await Store.TryCountSendAsync("a@example.com", Limit);

        Assert.True(await Store.TryCountSendAsync("b@example.com", Limit));
    }

    [SkippableFact]
    public async Task TryCountSend_UsesTheConfiguredMaxSends()
    {
        var one = new SendLimitOptions { MaxSends = 1, WindowMinutes = 10 };

        Assert.True(await Store.TryCountSendAsync("a@example.com", one));
        Assert.False(await Store.TryCountSendAsync("a@example.com", one));
    }

    [SkippableFact]
    public async Task TryCountSend_RefusedSendsAreNotCounted()
    {
        var two = new SendLimitOptions { MaxSends = 2, WindowMinutes = 10 };
        var three = new SendLimitOptions { MaxSends = 3, WindowMinutes = 10 };
        await Store.TryCountSendAsync("a@example.com", two);
        await Store.TryCountSendAsync("a@example.com", two);
        Assert.False(await Store.TryCountSendAsync("a@example.com", two));
        Assert.False(await Store.TryCountSendAsync("a@example.com", two));

        // Two sends were counted, however often the third was refused: a raised limit has room for one.
        Assert.True(await Store.TryCountSendAsync("a@example.com", three));
        Assert.False(await Store.TryCountSendAsync("a@example.com", three));
    }
}
