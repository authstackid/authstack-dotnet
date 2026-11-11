using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>The behaviour every IAuthStackChallengeStore must share, run against each backend by a
/// subclass that supplies the store.</summary>
public abstract class ChallengeStoreContract
{
    protected abstract IAuthStackChallengeStore Challenges { get; }

    private static PasskeyChallenge MakeChallenge(string id, int minutesFromNow = 5)
    {
        var expiresAt = DateTimeOffset.UtcNow.AddMinutes(minutesFromNow);
        return new PasskeyChallenge
        {
            ChallengeId = id,
            Challenge = "challenge-" + id,
            UserId = "user-1",
            Email = "a@example.com",
            ExpiresAt = expiresAt.ToString("O"),
            Ttl = expiresAt.ToUnixTimeSeconds(),
        };
    }

    private static DateTimeOffset InTenMinutes => DateTimeOffset.UtcNow.AddMinutes(10);

    private static SendLimitOptions Limit { get; } = new() { MaxSends = 3, WindowMinutes = 10 };

    [SkippableFact]
    public async Task Challenge_ConsumedOnce()
    {
        await Challenges.CreateAsync(MakeChallenge("c1"));

        var first = await Challenges.ConsumeAsync("c1");
        var second = await Challenges.ConsumeAsync("c1");

        Assert.NotNull(first);
        Assert.Equal("challenge-c1", first.Challenge);
        Assert.Equal("user-1", first.UserId);
        Assert.Equal("a@example.com", first.Email);
        Assert.Null(second);
    }

    [SkippableFact]
    public async Task Challenge_SignInChallengeKeepsNullUser()
    {
        var challenge = MakeChallenge("c1");
        challenge.UserId = null;
        challenge.Email = null;
        await Challenges.CreateAsync(challenge);

        var consumed = await Challenges.ConsumeAsync("c1");

        Assert.NotNull(consumed);
        Assert.Null(consumed.UserId);
        Assert.Null(consumed.Email);
    }

    [SkippableFact]
    public async Task Challenge_Expired_IsNotReturned()
    {
        await Challenges.CreateAsync(MakeChallenge("c1", minutesFromNow: -1));

        Assert.Null(await Challenges.ConsumeAsync("c1"));
    }

    [SkippableFact]
    public async Task EmailCode_RightHashConsumesOnce()
    {
        await Challenges.PutEmailCodeAsync("a@example.com", "hash-1", InTenMinutes, Limit);

        Assert.True(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-1"));
        Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-1"));
    }

    [SkippableFact]
    public async Task EmailCode_VoidAfterMaxWrongTries()
    {
        await Challenges.PutEmailCodeAsync("a@example.com", "hash-1", InTenMinutes, Limit);

        for (var i = 0; i < PasskeyEmailCodeLimits.MaxAttempts; i++)
            Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "wrong"));

        Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-1"));
    }

    [SkippableFact]
    public async Task EmailCode_RightHashOnTheLastTryStillConsumes()
    {
        await Challenges.PutEmailCodeAsync("a@example.com", "hash-1", InTenMinutes, Limit);

        for (var i = 0; i < PasskeyEmailCodeLimits.MaxAttempts - 1; i++)
            Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "wrong"));

        Assert.True(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-1"));
    }

    [SkippableFact]
    public async Task EmailCode_NewCodeReplacesOldAndResetsTries()
    {
        await Challenges.PutEmailCodeAsync("a@example.com", "hash-1", InTenMinutes, Limit);
        for (var i = 0; i < PasskeyEmailCodeLimits.MaxAttempts - 1; i++)
            await Challenges.ConsumeEmailCodeAsync("a@example.com", "wrong");

        await Challenges.PutEmailCodeAsync("a@example.com", "hash-2", InTenMinutes, Limit);

        Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-1"));
        Assert.True(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-2"));
    }

    [SkippableFact]
    public async Task EmailCode_RefusedPastMaxSendsInWindow()
    {
        for (var i = 0; i < Limit.MaxSends; i++)
            Assert.True(await Challenges.PutEmailCodeAsync("a@example.com", $"hash-{i}", InTenMinutes, Limit));

        Assert.False(await Challenges.PutEmailCodeAsync("a@example.com", "hash-x", InTenMinutes, Limit));
        // The refused send stored nothing: the last accepted code still works.
        Assert.True(await Challenges.ConsumeEmailCodeAsync("a@example.com", $"hash-{Limit.MaxSends - 1}"));
    }

    [SkippableFact]
    public async Task EmailCode_RefusedPastTheConfiguredMaxSends()
    {
        var one = new SendLimitOptions { MaxSends = 1, WindowMinutes = 10 };

        Assert.True(await Challenges.PutEmailCodeAsync("a@example.com", "hash-1", InTenMinutes, one));
        Assert.False(await Challenges.PutEmailCodeAsync("a@example.com", "hash-2", InTenMinutes, one));
    }

    [SkippableFact]
    public async Task EmailCode_LimitIsPerEmail()
    {
        for (var i = 0; i < Limit.MaxSends; i++)
            await Challenges.PutEmailCodeAsync("a@example.com", $"hash-{i}", InTenMinutes, Limit);

        Assert.True(await Challenges.PutEmailCodeAsync("b@example.com", "hash-b", InTenMinutes, Limit));
    }

    [SkippableFact]
    public async Task EmailCode_Expired_IsRefused()
    {
        await Challenges.PutEmailCodeAsync("a@example.com", "hash-1", DateTimeOffset.UtcNow.AddSeconds(-1), Limit);

        Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-1"));
    }

    /// <summary>The limit is per window, not per code: the window must outlast every code sent in it.
    /// A real wait, since each store takes its clock from the system and Redis and DynamoDB expire
    /// their own keys and items, so a fake date would not reach what this checks.</summary>
    [SkippableFact]
    public async Task EmailCode_WindowOutlivesTheCodes()
    {
        var hour = new SendLimitOptions { MaxSends = 3, WindowMinutes = 60 };
        for (var i = 0; i < hour.MaxSends; i++)
            Assert.True(await Challenges.PutEmailCodeAsync("a@example.com", $"hash-{i}", DateTimeOffset.UtcNow.AddSeconds(2), hour));

        await Task.Delay(TimeSpan.FromSeconds(3.5));

        Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-2"));
        Assert.False(await Challenges.PutEmailCodeAsync("a@example.com", "hash-x", InTenMinutes, hour));
    }
}
