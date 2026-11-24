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
            ExpiresAt = expiresAt.ToString("O"),
            Ttl = expiresAt.ToUnixTimeSeconds(),
        };
    }

    [SkippableFact]
    public async Task Challenge_ConsumedOnce()
    {
        await Challenges.CreateAsync(MakeChallenge("c1"));

        var first = await Challenges.ConsumeAsync("c1");
        var second = await Challenges.ConsumeAsync("c1");

        Assert.NotNull(first);
        Assert.Equal("challenge-c1", first.Challenge);
        Assert.Equal("user-1", first.UserId);
        Assert.Null(second);
    }

    [SkippableFact]
    public async Task Challenge_SignInChallengeKeepsNullUser()
    {
        var challenge = MakeChallenge("c1");
        challenge.UserId = null;
        await Challenges.CreateAsync(challenge);

        var consumed = await Challenges.ConsumeAsync("c1");

        Assert.NotNull(consumed);
        Assert.Null(consumed.UserId);
    }

    [SkippableFact]
    public async Task Challenge_Expired_IsNotReturned()
    {
        await Challenges.CreateAsync(MakeChallenge("c1", minutesFromNow: -1));

        Assert.Null(await Challenges.ConsumeAsync("c1"));
    }
}
