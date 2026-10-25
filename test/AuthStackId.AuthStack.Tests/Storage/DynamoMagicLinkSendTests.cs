using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Storage.Dynamo;
using Microsoft.Extensions.Options;
using Moq;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>The send counter's requests to DynamoDB, with the client mocked: the conditions are
/// DynamoDB's to evaluate, so a server run of these is by hand against DynamoDB Local.</summary>
public class DynamoMagicLinkSendTests
{
    private static readonly SendLimitOptions Three = new() { MaxSends = 3, WindowMinutes = 10 };

    private readonly Mock<IAmazonDynamoDB> _client = new();
    private readonly DynamoMagicLinkStore _sut;

    public DynamoMagicLinkSendTests()
    {
        _sut = new DynamoMagicLinkStore(
            new DynamoAuthDb(_client.Object, Options.Create(new DynamoOptions { TablePrefix = "app-" })));
    }

    private void UpdateSucceeds() =>
        _client.Setup(c => c.UpdateItemAsync(It.IsAny<UpdateItemRequest>(), default))
            .ReturnsAsync(new UpdateItemResponse());

    private void UpdateIsRefused() =>
        _client.Setup(c => c.UpdateItemAsync(It.IsAny<UpdateItemRequest>(), default))
            .ThrowsAsync(new ConditionalCheckFailedException("refused"));

    private void PutSucceeds() =>
        _client.Setup(c => c.PutItemAsync(It.IsAny<PutItemRequest>(), default))
            .ReturnsAsync(new PutItemResponse());

    private void PutIsRefused() =>
        _client.Setup(c => c.PutItemAsync(It.IsAny<PutItemRequest>(), default))
            .ThrowsAsync(new ConditionalCheckFailedException("refused"));

    [Fact]
    public async Task TryCountSend_InAWindowUnderTheLimit_CountsWithoutStartingAnother()
    {
        UpdateSucceeds();

        Assert.True(await _sut.TryCountSendAsync("a@example.com", Three));

        _client.Verify(c => c.PutItemAsync(It.IsAny<PutItemRequest>(), default), Times.Never);
    }

    [Fact]
    public async Task TryCountSend_NoWindowYet_StartsOne()
    {
        UpdateIsRefused();
        PutSucceeds();

        Assert.True(await _sut.TryCountSendAsync("a@example.com", Three));
    }

    [Fact]
    public async Task TryCountSend_WindowAtItsLimit_IsRefused()
    {
        UpdateIsRefused();
        PutIsRefused();

        Assert.False(await _sut.TryCountSendAsync("a@example.com", Three));
    }

    [Fact]
    public async Task TryCountSend_CountsAgainstTheTokensTableUnderAKeyWithoutTheAddress()
    {
        UpdateIsRefused();
        PutSucceeds();
        PutItemRequest? put = null;
        _client.Setup(c => c.PutItemAsync(It.IsAny<PutItemRequest>(), default))
            .Callback<PutItemRequest, CancellationToken>((r, _) => put = r)
            .ReturnsAsync(new PutItemResponse());

        await _sut.TryCountSendAsync("a@example.com", Three);

        Assert.Equal("app-authstack-magic-tokens", put!.TableName);
        var key = put.Item["tokenHash"].S;
        Assert.StartsWith("send#", key);
        Assert.DoesNotContain("a@example.com", key);
        Assert.DoesNotContain("@", key);
    }

    [Fact]
    public async Task TryCountSend_ExpiresTheCounterWithItsWindow()
    {
        UpdateIsRefused();
        PutItemRequest? put = null;
        _client.Setup(c => c.PutItemAsync(It.IsAny<PutItemRequest>(), default))
            .Callback<PutItemRequest, CancellationToken>((r, _) => put = r)
            .ReturnsAsync(new PutItemResponse());

        await _sut.TryCountSendAsync("a@example.com", Three);

        var startedAt = long.Parse(put!.Item["windowStartsAt"].N);
        Assert.Equal(startedAt + 600, long.Parse(put.Item["ttl"].N));
        Assert.Equal("1", put.Item["sends"].N);
    }

    [Fact]
    public async Task TryCountSend_PassesTheConfiguredMaxToTheCondition()
    {
        UpdateItemRequest? update = null;
        _client.Setup(c => c.UpdateItemAsync(It.IsAny<UpdateItemRequest>(), default))
            .Callback<UpdateItemRequest, CancellationToken>((r, _) => update = r)
            .ReturnsAsync(new UpdateItemResponse());

        await _sut.TryCountSendAsync("a@example.com", new SendLimitOptions { MaxSends = 7, WindowMinutes = 10 });

        Assert.Equal("7", update!.ExpressionAttributeValues[":max"].N);
    }

    [Fact]
    public async Task TryCountSend_SameAddressAlwaysUsesTheSameKey()
    {
        var keys = new List<string>();
        _client.Setup(c => c.UpdateItemAsync(It.IsAny<UpdateItemRequest>(), default))
            .Callback<UpdateItemRequest, CancellationToken>((r, _) => keys.Add(r.Key["tokenHash"].S))
            .ReturnsAsync(new UpdateItemResponse());

        await _sut.TryCountSendAsync("a@example.com", Three);
        await _sut.TryCountSendAsync("a@example.com", Three);
        await _sut.TryCountSendAsync("b@example.com", Three);

        Assert.Equal(keys[0], keys[1]);
        Assert.NotEqual(keys[0], keys[2]);
    }
}
