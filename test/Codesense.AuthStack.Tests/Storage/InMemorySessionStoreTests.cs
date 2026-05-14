using Codesense.AuthStack.Configuration;
using Codesense.AuthStack.Storage.InMemory;
using Microsoft.Extensions.Options;

namespace Codesense.AuthStack.Tests.Storage;

public class InMemorySessionStoreTests
{
    private readonly InMemorySessionStore _sut = new(Options.Create(new AuthStackOptions
    {
        RefreshTokenDays = 30
    }));

    [Fact]
    public async Task CreateAsync_ReturnsSessionWithExpiry()
    {
        var AuthStackSession = await _sut.CreateAsync("AuthStackIdentity-1", "token-abc", "google");

        Assert.Equal("AuthStackIdentity-1", AuthStackSession.UserId);
        Assert.Equal("token-abc", AuthStackSession.RefreshToken);
        Assert.Equal("google", AuthStackSession.Provider);
        Assert.NotEmpty(AuthStackSession.ExpiresAt);

        var expiry = DateTimeOffset.Parse(AuthStackSession.ExpiresAt);
        Assert.True(expiry > DateTimeOffset.UtcNow.AddDays(29));
    }

    [Fact]
    public async Task GetAsync_NonExistent_ReturnsNull()
    {
        var result = await _sut.GetAsync("unknown");
        Assert.Null(result);
    }

    [Fact]
    public async Task GetAsync_AfterCreate_ReturnsSession()
    {
        await _sut.CreateAsync("AuthStackIdentity-1", "token-abc", "github");

        var result = await _sut.GetAsync("token-abc");
        Assert.NotNull(result);
        Assert.Equal("AuthStackIdentity-1", result.UserId);
        Assert.Equal("github", result.Provider);
    }

    [Fact]
    public async Task DeleteAsync_RemovesSession()
    {
        await _sut.CreateAsync("AuthStackIdentity-1", "token-abc", "microsoft");
        await _sut.DeleteAsync("token-abc");

        var result = await _sut.GetAsync("token-abc");
        Assert.Null(result);
    }

    [Fact]
    public async Task DeleteAsync_NonExistent_DoesNotThrow()
    {
        await _sut.DeleteAsync("unknown"); // should not throw
    }
}
