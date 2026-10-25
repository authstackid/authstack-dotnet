using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Storage.Dynamo;
using Microsoft.Extensions.Options;
using Moq;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>The active-user transactions and reads against DynamoDB, with the client mocked: the
/// condition is DynamoDB's to evaluate, so a server run of these is by hand against DynamoDB Local.</summary>
public class DynamoStatsStoreTests
{
    private readonly Mock<IAmazonDynamoDB> _client = new();
    private readonly DynamoStatsStore _sut;

    public DynamoStatsStoreTests()
    {
        _sut = new DynamoStatsStore(
            new DynamoAuthDb(_client.Object, Options.Create(new DynamoOptions { TablePrefix = "app-" })));
    }

    private static TransactionCanceledException Cancelled(params string[] codes) =>
        new("cancelled") { CancellationReasons = codes.Select(code => new CancellationReason { Code = code }).ToList() };

    private List<TransactWriteItemsRequest> TransactionsSucceed()
    {
        var requests = new List<TransactWriteItemsRequest>();
        _client.Setup(c => c.TransactWriteItemsAsync(It.IsAny<TransactWriteItemsRequest>(), default))
            .Callback<TransactWriteItemsRequest, CancellationToken>((r, _) => requests.Add(r))
            .ReturnsAsync(new TransactWriteItemsResponse());
        return requests;
    }

    [Fact]
    public async Task RecordActiveUser_FirstSignInInABucket_PutsTheMembershipAndAddsOneInOneTransaction()
    {
        var requests = TransactionsSucceed();

        await _sut.RecordActiveUserAsync(["2026-09"], "u1");

        var request = Assert.Single(requests);
        Assert.Equal(2, request.TransactItems.Count);
        var put = request.TransactItems[0].Put;
        Assert.Equal("app-authstack-stats", put.TableName);
        Assert.Equal("au#2026-09#u1", put.Item["period"].S);
        Assert.Equal("attribute_not_exists(#period)", put.ConditionExpression);
        var update = request.TransactItems[1].Update;
        Assert.Equal("app-authstack-stats", update.TableName);
        Assert.Equal("2026-09", update.Key["period"].S);
        Assert.Equal("ADD ActiveUsers :one", update.UpdateExpression);
        Assert.Equal("1", update.ExpressionAttributeValues[":one"].N);
    }

    [Fact]
    public async Task RecordActiveUser_RunsOneTransactionPerPeriod()
    {
        var requests = TransactionsSucceed();

        await _sut.RecordActiveUserAsync(["all-time", "2026", "2026-09", "2026-09-27", "2026-W39"], "u1");

        Assert.Equal(
            ["2026", "2026-09", "2026-09-27", "2026-W39", "all-time"],
            requests.Select(r => r.TransactItems[1].Update.Key["period"].S).Order());
    }

    [Fact]
    public async Task RecordActiveUser_DayAndWeekMemberships_ExpireADayAfterTheBucketEnds()
    {
        var requests = TransactionsSucceed();

        await _sut.RecordActiveUserAsync(["2026-09-27", "2026-W39"], "u1");

        var expectedExpiry = new DateTimeOffset(2026, 9, 29, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds().ToString();
        Assert.All(requests, r => Assert.Equal(expectedExpiry, r.TransactItems[0].Put.Item["ttl"].N));
    }

    [Theory]
    [InlineData("all-time")]
    [InlineData("2026")]
    [InlineData("2026-09")]
    public async Task RecordActiveUser_MonthYearAndAllTimeMemberships_NeverExpire(string period)
    {
        var requests = TransactionsSucceed();

        await _sut.RecordActiveUserAsync([period], "u1");

        Assert.False(Assert.Single(requests).TransactItems[0].Put.Item.ContainsKey("ttl"));
    }

    [Fact]
    public async Task RecordActiveUser_UserAlreadyInTheBucket_ChangesNothingAndDoesNotThrow()
    {
        _client.Setup(c => c.TransactWriteItemsAsync(It.IsAny<TransactWriteItemsRequest>(), default))
            .ThrowsAsync(Cancelled("ConditionalCheckFailed", "None"));

        await _sut.RecordActiveUserAsync(["2026-09"], "u1");

        _client.Verify(c => c.TransactWriteItemsAsync(It.IsAny<TransactWriteItemsRequest>(), default), Times.Once);
    }

    [Fact]
    public async Task RecordActiveUser_ConflictWithAnotherTransaction_IsRetried()
    {
        var attempts = 0;
        _client.Setup(c => c.TransactWriteItemsAsync(It.IsAny<TransactWriteItemsRequest>(), default))
            .Returns(() => ++attempts == 1
                ? Task.FromException<TransactWriteItemsResponse>(Cancelled("TransactionConflict", "TransactionConflict"))
                : Task.FromResult(new TransactWriteItemsResponse()));

        await _sut.RecordActiveUserAsync(["2026-09"], "u1");

        Assert.Equal(2, attempts);
    }

    [Fact]
    public async Task RecordActiveUser_ConflictThatKeepsHappening_GivesUpAfterThreeAttempts()
    {
        _client.Setup(c => c.TransactWriteItemsAsync(It.IsAny<TransactWriteItemsRequest>(), default))
            .ThrowsAsync(Cancelled("TransactionConflict", "TransactionConflict"));

        await Assert.ThrowsAsync<TransactionCanceledException>(() => _sut.RecordActiveUserAsync(["2026-09"], "u1"));

        _client.Verify(c => c.TransactWriteItemsAsync(It.IsAny<TransactWriteItemsRequest>(), default), Times.Exactly(3));
    }

    [Fact]
    public async Task RecordActiveUser_ThrottledTransaction_Throws()
    {
        _client.Setup(c => c.TransactWriteItemsAsync(It.IsAny<TransactWriteItemsRequest>(), default))
            .ThrowsAsync(Cancelled("ThrottlingError", "None"));

        await Assert.ThrowsAsync<TransactionCanceledException>(() => _sut.RecordActiveUserAsync(["2026-09"], "u1"));

        _client.Verify(c => c.TransactWriteItemsAsync(It.IsAny<TransactWriteItemsRequest>(), default), Times.Once);
    }

    [Fact]
    public async Task Get_ReadsActiveUsersFromTheCounterOnTheBucketItem()
    {
        _client.Setup(c => c.GetItemAsync(It.IsAny<GetItemRequest>(), default))
            .ReturnsAsync(new GetItemResponse
            {
                IsItemSet = true,
                Item = new Dictionary<string, AttributeValue>
                {
                    ["period"] = new() { S = "2026-09" },
                    ["SignUps"] = new() { N = "12" },
                    ["ActiveUsers"] = new() { N = "97" },
                },
            });

        var snapshot = await _sut.GetAsync("2026-09");

        Assert.Equal(97, snapshot.Counters["ActiveUsers"]);
        Assert.Equal(12, snapshot.Counters["SignUps"]);
    }

    [Fact]
    public async Task Get_BucketWithNoItem_HasNoCounters()
    {
        _client.Setup(c => c.GetItemAsync(It.IsAny<GetItemRequest>(), default))
            .ReturnsAsync(new GetItemResponse { IsItemSet = false });

        var snapshot = await _sut.GetAsync("2026-09");

        Assert.Empty(snapshot.Counters);
    }
}
