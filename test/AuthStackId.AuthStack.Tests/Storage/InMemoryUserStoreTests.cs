using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.InMemory;

namespace AuthStackId.AuthStack.Tests.Storage;

public class InMemoryUserStoreTests
{
    private readonly InMemoryUserStore _sut = new();

    private static AuthStackUser MakeUser(string id = "user-1", string email = "test@example.com") => new()
    {
        UserId = id,
        Email = email,
        Name = "Test User",
        CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
        LastLoginAt = DateTimeOffset.UtcNow.ToString("O")
    };

    [Fact]
    public async Task GetAsync_NonExistent_ReturnsNull()
    {
        var result = await _sut.GetAsync("unknown");
        Assert.Null(result);
    }

    [Fact]
    public async Task SaveAndGetAsync_ReturnsUser()
    {
        var user = MakeUser();
        await _sut.SaveAsync(user);

        var result = await _sut.GetAsync("user-1");
        Assert.NotNull(result);
        Assert.Equal("user-1", result.UserId);
        Assert.Equal("test@example.com", result.Email);
    }

    [Fact]
    public async Task GetByEmailAsync_NonExistent_ReturnsNull()
    {
        var result = await _sut.GetByEmailAsync("nobody@example.com");
        Assert.Null(result);
    }

    [Fact]
    public async Task GetByEmailAsync_CaseInsensitive_ReturnsUser()
    {
        await _sut.SaveAsync(MakeUser(email: "Test@Example.COM"));

        var result = await _sut.GetByEmailAsync("test@example.com");
        Assert.NotNull(result);
    }

    [Fact]
    public async Task SaveAsync_OverwritesExisting()
    {
        var user = MakeUser();
        await _sut.SaveAsync(user);

        user.Name = "Updated";
        await _sut.SaveAsync(user);

        var result = await _sut.GetAsync("user-1");
        Assert.Equal("Updated", result!.Name);
    }

    [Fact]
    public async Task CreateAsync_NewUser_ReturnsUser()
    {
        var user = MakeUser();
        var result = await _sut.CreateAsync(user);

        Assert.Equal(user.UserId, result.UserId);
        Assert.Equal(user.Email, result.Email);

        var byId = await _sut.GetAsync(user.UserId);
        Assert.NotNull(byId);
    }

    [Fact]
    public async Task CreateAsync_DuplicateEmail_Throws()
    {
        await _sut.CreateAsync(MakeUser());

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _sut.CreateAsync(MakeUser(id: "user-2")));
    }

    [Fact]
    public async Task CreateAsync_DuplicateEmail_CaseInsensitive_Throws()
    {
        await _sut.CreateAsync(MakeUser(email: "Test@Example.COM"));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _sut.CreateAsync(MakeUser(id: "user-2", email: "test@example.com")));
    }
}
