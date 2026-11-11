using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.Dynamo;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>The passkey store contract against a real DynamoDB Local, with tables of its own.</summary>
public class DynamoPasskeyStoreTests : PasskeyStoreContract, IAsyncLifetime
{
    private DynamoTestServer? _server;
    private DynamoChallengeStore? _challenges;
    private DynamoCredentialStore? _credentials;

    protected override IAuthStackChallengeStore Challenges => _challenges!;
    protected override IAuthStackCredentialStore Credentials => _credentials!;

    public async Task InitializeAsync()
    {
        _server = await DynamoTestServer.CreateAsync(
            DynamoTestTable.PasskeyChallenges, DynamoTestTable.PasskeyEmailCodes, DynamoTestTable.PasskeyCredentials);
        _challenges = new DynamoChallengeStore(_server.Db);
        _credentials = new DynamoCredentialStore(_server.Db);
    }

    public async Task DisposeAsync()
    {
        if (_server is not null) await _server.DisposeAsync();
    }

    private async Task<int> StoredAttemptsAsync(string email)
    {
        var item = (await _server!.Client.GetItemAsync(
            _server.TableName(DynamoTestTable.PasskeyEmailCodes),
            new Dictionary<string, AttributeValue> { ["email"] = new() { S = email } },
            consistentRead: true)).Item;
        return int.Parse(item["attempts"].N);
    }

    private static async Task<int> CountWinnersAsync(int callers, Func<Task<bool>> attempt) =>
        (await Task.WhenAll(Enumerable.Range(0, callers).Select(_ => Task.Run(attempt)))).Count(won => won);

    /// <summary>39 guesses start together. Each takes a try before it may look at the code, and only
    /// MaxAttempts tries exist, so only that many are ever checked. Checking first and counting the
    /// miss afterwards let every guess that started together see a count still under the limit.</summary>
    [SkippableFact]
    public async Task EmailCode_ManyGuessesAtOnceTakeNoMoreTriesThanTheLimitAllows()
    {
        var limit = new SendLimitOptions { MaxSends = 3, WindowMinutes = 60 };
        await Challenges.PutEmailCodeAsync("a@example.com", "hash-1", DateTimeOffset.UtcNow.AddMinutes(10), limit);

        await Task.WhenAll(Enumerable.Range(0, 39).Select(_ => Task.Run(() => Challenges.ConsumeEmailCodeAsync("a@example.com", "wrong"))));

        Assert.Equal(PasskeyEmailCodeLimits.MaxAttempts, await StoredAttemptsAsync("a@example.com"));
        Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-1"));
    }

    [SkippableFact]
    public async Task EmailCode_IsSpentByOneOfManyCallersAtOnce()
    {
        var limit = new SendLimitOptions { MaxSends = 3, WindowMinutes = 60 };
        await Challenges.PutEmailCodeAsync("a@example.com", "hash-1", DateTimeOffset.UtcNow.AddMinutes(10), limit);

        var winners = await CountWinnersAsync(8, () => Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-1"));

        Assert.Equal(1, winners);
    }

    [SkippableFact]
    public async Task EmailCode_AnExpiredCodeTakesNoTry()
    {
        var limit = new SendLimitOptions { MaxSends = 3, WindowMinutes = 60 };
        await Challenges.PutEmailCodeAsync("a@example.com", "hash-1", DateTimeOffset.UtcNow.AddMinutes(-1), limit);

        Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "wrong"));
        Assert.False(await Challenges.ConsumeEmailCodeAsync("a@example.com", "hash-1"));

        Assert.Equal(0, await StoredAttemptsAsync("a@example.com"));
    }

    /// <summary>DynamoDB Local never runs the TTL cleanup that real DynamoDB does, so the wait in
    /// the contract cannot catch an item that is expired too early. What it can check is the TTL
    /// the store writes: cleanup deletes the item that holds the window, so it must be no earlier
    /// than the window's end.</summary>
    [SkippableFact]
    public async Task EmailCode_ItemIsKeptUntilTheWindowEnds()
    {
        var hour = new SendLimitOptions { MaxSends = 3, WindowMinutes = 60 };

        for (var send = 1; send <= hour.MaxSends; send++)
        {
            await Challenges.PutEmailCodeAsync("a@example.com", $"hash-{send}", DateTimeOffset.UtcNow.AddMinutes(10), hour);

            var item = (await _server!.Client.GetItemAsync(
                _server.TableName(DynamoTestTable.PasskeyEmailCodes),
                new Dictionary<string, AttributeValue> { ["email"] = new() { S = "a@example.com" } })).Item;
            var windowEnd = long.Parse(item["windowStartsAt"].N) + (long)hour.Window.TotalSeconds;
            Assert.True(long.Parse(item["ttl"].N) >= windowEnd, $"After send {send}, the item expires before its window ends.");
        }
    }
}
