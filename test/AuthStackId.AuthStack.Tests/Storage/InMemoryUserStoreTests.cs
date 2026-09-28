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

    [Fact]
    public async Task ListNewestFirstAsync_ReturnsNewestFirst()
    {
        var now = DateTimeOffset.UtcNow;
        await _sut.SaveAsync(new AuthStackUser { UserId = "user-1", Email = "a@example.com", Name = "A", CreatedAt = now.AddMinutes(-2).ToString("O"), LastLoginAt = now.ToString("O") });
        await _sut.SaveAsync(new AuthStackUser { UserId = "user-2", Email = "b@example.com", Name = "B", CreatedAt = now.AddMinutes(-1).ToString("O"), LastLoginAt = now.ToString("O") });
        await _sut.SaveAsync(new AuthStackUser { UserId = "user-3", Email = "c@example.com", Name = "C", CreatedAt = now.ToString("O"), LastLoginAt = now.ToString("O") });

        var page = await _sut.ListNewestFirstAsync(cursor: null, pageSize: 25);

        Assert.Equal(["user-3", "user-2", "user-1"], page.Users.Select(u => u.UserId));
        Assert.Null(page.NextCursor);
    }

    [Fact]
    public async Task ListNewestFirstAsync_PageSize_SetsNextCursor()
    {
        var now = DateTimeOffset.UtcNow;
        for (var i = 0; i < 3; i++)
            await _sut.SaveAsync(new AuthStackUser { UserId = $"user-{i}", Email = $"u{i}@example.com", Name = "N", CreatedAt = now.AddMinutes(i).ToString("O"), LastLoginAt = now.ToString("O") });

        var page1 = await _sut.ListNewestFirstAsync(cursor: null, pageSize: 2);
        Assert.Equal(2, page1.Users.Count);
        Assert.NotNull(page1.NextCursor);

        var page2 = await _sut.ListNewestFirstAsync(page1.NextCursor, pageSize: 2);
        Assert.Single(page2.Users);
        Assert.Null(page2.NextCursor);
    }

    [Fact]
    public async Task FindByEmailAsync_DelegatesToGetByEmail()
    {
        await _sut.SaveAsync(MakeUser(email: "find-me@example.com"));
        var result = await _sut.FindByEmailAsync("find-me@example.com");
        Assert.NotNull(result);
    }

    [Fact]
    public async Task FindByIdAsync_DelegatesToGet()
    {
        await _sut.SaveAsync(MakeUser("user-9"));
        var result = await _sut.FindByIdAsync("user-9");
        Assert.NotNull(result);
    }
}
