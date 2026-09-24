using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public class EfCoreUserStoreTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly EfCoreUserStore _sut;

    public EfCoreUserStoreTests()
    {
        var (factory, connection) = EfCoreTestDb.CreateFactory();
        _connection = connection;
        _sut = new EfCoreUserStore(factory);
    }

    public void Dispose() => _connection.Dispose();

    [Fact]
    public async Task GetAsync_NonExistent_ReturnsNull()
    {
        var result = await _sut.GetAsync("unknown");
        Assert.Null(result);
    }

    [Fact]
    public async Task SaveAndGetAsync_ReturnsUser()
    {
        var user = MakeUser("u1", "test@example.com");
        await _sut.SaveAsync(user);
        var result = await _sut.GetAsync("u1");
        Assert.NotNull(result);
        Assert.Equal("u1", result.UserId);
        Assert.Equal("test@example.com", result.Email);
    }

    [Fact]
    public async Task GetByEmailAsync_CaseInsensitive_ReturnsUser()
    {
        await _sut.SaveAsync(MakeUser("u1", "Test@Example.COM"));
        var result = await _sut.GetByEmailAsync("test@example.com");
        Assert.NotNull(result);
        Assert.Equal("u1", result.UserId);
    }

    [Fact]
    public async Task SaveAsync_OverwritesExisting()
    {
        var user = MakeUser("u1", "test@example.com");
        await _sut.SaveAsync(user);
        user.Name = "Updated Name";
        await _sut.SaveAsync(user);
        var result = await _sut.GetAsync("u1");
        Assert.Equal("Updated Name", result!.Name);
    }

    [Fact]
    public async Task CreateAsync_NewUser_ReturnsUser()
    {
        var user = MakeUser("u1", "test@example.com");
        var result = await _sut.CreateAsync(user);
        Assert.Equal("u1", result.UserId);
        Assert.Equal("test@example.com", result.Email);
    }

    [Fact]
    public async Task CreateAsync_DuplicateEmail_Throws()
    {
        await _sut.CreateAsync(MakeUser("u1", "test@example.com"));
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => _sut.CreateAsync(MakeUser("u2", "test@example.com")));
    }

    [Fact]
    public async Task CreateAsync_DuplicateEmail_CaseInsensitive_Throws()
    {
        await _sut.CreateAsync(MakeUser("u1", "Test@Example.com"));
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => _sut.CreateAsync(MakeUser("u2", "test@example.com")));
    }

    private static AuthStackUser MakeUser(string userId, string email) => new()
    {
        UserId = userId,
        Email = email,
        Name = "Test User",
        CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
        LastLoginAt = DateTimeOffset.UtcNow.ToString("O")
    };
}
