using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>The behaviour every IAuthStackChallengeStore and IAuthStackCredentialStore must share,
/// run against each backend by a subclass that supplies the stores.</summary>
public abstract class PasskeyStoreContract
{
    protected abstract IAuthStackChallengeStore Challenges { get; }
    protected abstract IAuthStackCredentialStore Credentials { get; }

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

    private static PasskeyCredential MakeCredential(string id, string userId = "user-1", string createdAt = "2026-10-01T00:00:00.0000000+00:00") => new()
    {
        CredentialId = id,
        UserId = userId,
        PublicKey = "pk-" + id,
        Aaguid = Guid.Empty.ToString(),
        SignCount = 0,
        CreatedAt = createdAt,
        LastUsedAt = createdAt,
    };

    private static DateTimeOffset InTenMinutes => DateTimeOffset.UtcNow.AddMinutes(10);

    private static SendLimitOptions Limit { get; } = new() { MaxSends = 3, WindowMinutes = 10 };

    [Fact]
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

    [Fact]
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

    [Fact]
    public async Task Challenge_Expired_IsNotReturned()
    {
        await Challenges.CreateAsync(MakeChallenge("c1", minutesFromNow: -1));

        Assert.Null(await Challenges.ConsumeAsync("c1"));
    }

    [Fact]
    public async Task EmailCode_RightHashConsumesOnce()
    {
        await Challenges.PutEmailCodeAsync("a@example.com", "hash-1", InTenMinutes, Limit);

        Assert.True(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-1"));
        Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-1"));
    }

    [Fact]
    public async Task EmailCode_VoidAfterMaxWrongTries()
    {
        await Challenges.PutEmailCodeAsync("a@example.com", "hash-1", InTenMinutes, Limit);

        for (var i = 0; i < PasskeyEmailCodeLimits.MaxAttempts; i++)
            Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "wrong"));

        Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-1"));
    }

    [Fact]
    public async Task EmailCode_NewCodeReplacesOldAndResetsTries()
    {
        await Challenges.PutEmailCodeAsync("a@example.com", "hash-1", InTenMinutes, Limit);
        for (var i = 0; i < PasskeyEmailCodeLimits.MaxAttempts - 1; i++)
            await Challenges.ConsumeEmailCodeAsync("a@example.com", "wrong");

        await Challenges.PutEmailCodeAsync("a@example.com", "hash-2", InTenMinutes, Limit);

        Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-1"));
        Assert.True(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-2"));
    }

    [Fact]
    public async Task EmailCode_RefusedPastMaxSendsInWindow()
    {
        for (var i = 0; i < Limit.MaxSends; i++)
            Assert.True(await Challenges.PutEmailCodeAsync("a@example.com", $"hash-{i}", InTenMinutes, Limit));

        Assert.False(await Challenges.PutEmailCodeAsync("a@example.com", "hash-x", InTenMinutes, Limit));
        // The refused send stored nothing: the last accepted code still works.
        Assert.True(await Challenges.ConsumeEmailCodeAsync("a@example.com", $"hash-{Limit.MaxSends - 1}"));
    }

    [Fact]
    public async Task EmailCode_RefusedPastTheConfiguredMaxSends()
    {
        var one = new SendLimitOptions { MaxSends = 1, WindowMinutes = 10 };

        Assert.True(await Challenges.PutEmailCodeAsync("a@example.com", "hash-1", InTenMinutes, one));
        Assert.False(await Challenges.PutEmailCodeAsync("a@example.com", "hash-2", InTenMinutes, one));
    }

    [Fact]
    public async Task EmailCode_LimitIsPerEmail()
    {
        for (var i = 0; i < Limit.MaxSends; i++)
            await Challenges.PutEmailCodeAsync("a@example.com", $"hash-{i}", InTenMinutes, Limit);

        Assert.True(await Challenges.PutEmailCodeAsync("b@example.com", "hash-b", InTenMinutes, Limit));
    }

    [Fact]
    public async Task EmailCode_Expired_IsRefused()
    {
        await Challenges.PutEmailCodeAsync("a@example.com", "hash-1", DateTimeOffset.UtcNow.AddSeconds(-1), Limit);

        Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-1"));
    }

    [Fact]
    public async Task Credential_CreateAndGet()
    {
        await Credentials.CreateAsync(MakeCredential("cred-1"));

        var credential = await Credentials.GetAsync("cred-1");

        Assert.NotNull(credential);
        Assert.Equal("user-1", credential.UserId);
        Assert.Equal("pk-cred-1", credential.PublicKey);
        Assert.Null(await Credentials.GetAsync("cred-2"));
    }

    [Fact]
    public async Task Credential_DuplicateIdIsRefused()
    {
        await Credentials.CreateAsync(MakeCredential("cred-1"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => Credentials.CreateAsync(MakeCredential("cred-1", userId: "user-2")));
        Assert.Equal("user-1", (await Credentials.GetAsync("cred-1"))!.UserId);
    }

    [Fact]
    public async Task Credential_GetForUser_ReturnsOnlyTheirsOldestFirst()
    {
        await Credentials.CreateAsync(MakeCredential("cred-b", createdAt: "2026-10-02T00:00:00.0000000+00:00"));
        await Credentials.CreateAsync(MakeCredential("cred-a", createdAt: "2026-10-01T00:00:00.0000000+00:00"));
        await Credentials.CreateAsync(MakeCredential("cred-other", userId: "user-2"));

        var credentials = await Credentials.GetForUserAsync("user-1");

        Assert.Equal(["cred-a", "cred-b"], credentials.Select(c => c.CredentialId));
    }

    [Fact]
    public async Task Credential_UpdateSignCount()
    {
        await Credentials.CreateAsync(MakeCredential("cred-1"));

        await Credentials.UpdateSignCountAsync("cred-1", 7, "2026-10-24T00:00:00.0000000+00:00");

        var credential = await Credentials.GetAsync("cred-1");
        Assert.Equal(7, credential!.SignCount);
        Assert.Equal("2026-10-24T00:00:00.0000000+00:00", credential.LastUsedAt);
    }

    [Fact]
    public async Task Credential_RenameChangesOnlyTheName()
    {
        await Credentials.CreateAsync(MakeCredential("cred-1"));
        await Credentials.CreateAsync(MakeCredential("cred-2"));

        await Credentials.RenameAsync("cred-1", "MacBook Pro");

        var renamed = await Credentials.GetAsync("cred-1");
        Assert.Equal("MacBook Pro", renamed!.DeviceName);
        Assert.Equal("pk-cred-1", renamed.PublicKey);
        Assert.Equal("", (await Credentials.GetAsync("cred-2"))!.DeviceName);
    }

    [Fact]
    public async Task Credential_RenameOfARemovedPasskeyCreatesNothing()
    {
        await Credentials.RenameAsync("cred-gone", "Ghost");

        Assert.Null(await Credentials.GetAsync("cred-gone"));
    }

    [Fact]
    public async Task Credential_DeleteRemovesOnlyThatPasskey()
    {
        await Credentials.CreateAsync(MakeCredential("cred-1"));
        await Credentials.CreateAsync(MakeCredential("cred-2"));

        await Credentials.DeleteAsync("cred-1");

        Assert.Null(await Credentials.GetAsync("cred-1"));
        Assert.Equal(["cred-2"], (await Credentials.GetForUserAsync("user-1")).Select(c => c.CredentialId));
    }

    [Fact]
    public async Task Credential_DeleteOfAMissingPasskeyDoesNotThrow()
    {
        await Credentials.DeleteAsync("cred-gone");
    }

    [Fact]
    public async Task Credential_DeletedIdCanBeRegisteredAgain()
    {
        await Credentials.CreateAsync(MakeCredential("cred-1"));
        await Credentials.DeleteAsync("cred-1");

        await Credentials.CreateAsync(MakeCredential("cred-1", userId: "user-2"));

        Assert.Equal("user-2", (await Credentials.GetAsync("cred-1"))!.UserId);
    }
}
