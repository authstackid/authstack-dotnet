using Codesense.AuthStack.Models;
using Codesense.AuthStack.Storage.InMemory;

namespace Codesense.AuthStack.Tests.Storage;

public class InMemoryIdentityStoreTests
{
    private readonly InMemoryIdentityStore _sut = new();

    private static AuthStackIdentity MakeUser(string id = "AuthStackIdentity-1", string email = "test@example.com") => new()
    {
        UserId = id,
        Email = email,
        DisplayName = "Test AuthStackIdentity",
        Providers = ["google"],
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
        var AuthStackIdentity = MakeUser();
        await _sut.SaveAsync(AuthStackIdentity);

        var result = await _sut.GetAsync("AuthStackIdentity-1");
        Assert.NotNull(result);
        Assert.Equal("AuthStackIdentity-1", result.UserId);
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
        var AuthStackIdentity = MakeUser();
        await _sut.SaveAsync(AuthStackIdentity);

        AuthStackIdentity.DisplayName = "Updated";
        await _sut.SaveAsync(AuthStackIdentity);

        var result = await _sut.GetAsync("AuthStackIdentity-1");
        Assert.Equal("Updated", result!.DisplayName);
    }

    [Fact]
    public async Task CreateAsync_NewUser_ReturnsIdentity()
    {
        var identity = MakeUser();
        var result = await _sut.CreateAsync(identity);

        Assert.Equal(identity.UserId, result.UserId);
        Assert.Equal(identity.Email, result.Email);

        var byId = await _sut.GetAsync(identity.UserId);
        Assert.NotNull(byId);
    }

    [Fact]
    public async Task CreateAsync_DuplicateEmail_Throws()
    {
        await _sut.CreateAsync(MakeUser());

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _sut.CreateAsync(MakeUser(id: "AuthStackIdentity-2")));
    }

    [Fact]
    public async Task CreateAsync_DuplicateEmail_CaseInsensitive_Throws()
    {
        await _sut.CreateAsync(MakeUser(email: "Test@Example.COM"));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _sut.CreateAsync(MakeUser(id: "AuthStackIdentity-2", email: "test@example.com")));
    }
}
