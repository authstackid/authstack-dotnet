using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.EfCore.Stores;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public abstract class EfCoreMagicLinkStoreTests : IDisposable
{
    public sealed class Sqlite() : EfCoreMagicLinkStoreTests(EfCoreDatabase.Sqlite);

    public sealed class PostgreSql() : EfCoreMagicLinkStoreTests(EfCoreDatabase.PostgreSql);

    public sealed class SqlServer() : EfCoreMagicLinkStoreTests(EfCoreDatabase.SqlServer);

    private readonly EfCoreTestDb _db;
    private readonly EfCoreMagicLinkStore _sut;

    private EfCoreMagicLinkStoreTests(EfCoreDatabase database)
    {
        _db = EfCoreTestDb.Create(database);
        _sut = new EfCoreMagicLinkStore(_db.Factory);
    }

    public void Dispose() => _db.Dispose();

    private static MagicLinkToken MakeToken(string hash, int minutesFromNow = 10) =>
        new()
        {
            TokenHash = hash,
            Email = "user@example.com",
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(minutesFromNow).ToString("O"),
            Ttl = DateTimeOffset.UtcNow.AddMinutes(minutesFromNow).ToUnixTimeSeconds()
        };

    [SkippableFact]
    public async Task StoreAndConsumeAsync_ReturnsToken()
    {
        await _sut.StoreAsync(MakeToken("hash-1"));
        var result = await _sut.ConsumeAsync("hash-1");
        Assert.NotNull(result);
        Assert.Equal("hash-1", result.TokenHash);
        Assert.Equal("user@example.com", result.Email);
    }

    [SkippableFact]
    public async Task ConsumeAsync_AlreadyConsumed_ReturnsNull()
    {
        await _sut.StoreAsync(MakeToken("hash-1"));
        await _sut.ConsumeAsync("hash-1");
        var result = await _sut.ConsumeAsync("hash-1");
        Assert.Null(result);
    }

    [SkippableFact]
    public async Task ConsumeAsync_Expired_ReturnsNull()
    {
        await _sut.StoreAsync(MakeToken("hash-expired", minutesFromNow: -1));
        var result = await _sut.ConsumeAsync("hash-expired");
        Assert.Null(result);
    }

    [SkippableFact]
    public async Task ConsumeAsync_NonExistent_ReturnsNull()
    {
        var result = await _sut.ConsumeAsync("hash-unknown");
        Assert.Null(result);
    }
}
