using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using Microsoft.Data.Sqlite;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public class EfCoreMagicLinkStoreTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly EfCoreMagicLinkStore _sut;

    public EfCoreMagicLinkStoreTests()
    {
        var (factory, connection) = EfCoreTestDb.CreateFactory();
        _connection = connection;
        _sut = new EfCoreMagicLinkStore(factory);
    }

    public void Dispose() => _connection.Dispose();

    private static MagicLinkToken MakeToken(string hash, int minutesFromNow = 10) =>
        new()
        {
            TokenHash = hash,
            Email = "user@example.com",
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(minutesFromNow).ToString("O"),
            Ttl = DateTimeOffset.UtcNow.AddMinutes(minutesFromNow).ToUnixTimeSeconds()
        };

    [Fact]
    public async Task StoreAndConsumeAsync_ReturnsToken()
    {
        await _sut.StoreAsync(MakeToken("hash-1"));
        var result = await _sut.ConsumeAsync("hash-1");
        Assert.NotNull(result);
        Assert.Equal("hash-1", result.TokenHash);
        Assert.Equal("user@example.com", result.Email);
    }

    [Fact]
    public async Task ConsumeAsync_AlreadyConsumed_ReturnsNull()
    {
        await _sut.StoreAsync(MakeToken("hash-1"));
        await _sut.ConsumeAsync("hash-1");
        var result = await _sut.ConsumeAsync("hash-1");
        Assert.Null(result);
    }

    [Fact]
    public async Task ConsumeAsync_Expired_ReturnsNull()
    {
        await _sut.StoreAsync(MakeToken("hash-expired", minutesFromNow: -1));
        var result = await _sut.ConsumeAsync("hash-expired");
        Assert.Null(result);
    }

    [Fact]
    public async Task ConsumeAsync_NonExistent_ReturnsNull()
    {
        var result = await _sut.ConsumeAsync("hash-unknown");
        Assert.Null(result);
    }
}
