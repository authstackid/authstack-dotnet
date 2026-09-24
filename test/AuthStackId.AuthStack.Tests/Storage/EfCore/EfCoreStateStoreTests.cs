using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage.EfCore;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using Microsoft.Data.Sqlite;

namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

public class EfCoreStateStoreTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly EfCoreStateStore _sut;

    public EfCoreStateStoreTests()
    {
        var (factory, connection) = EfCoreTestDb.CreateFactory();
        _connection = connection;
        _sut = new EfCoreStateStore(factory);
    }

    public void Dispose() => _connection.Dispose();

    [Fact]
    public async Task CreateAndGetAsync_ReturnsState()
    {
        await _sut.CreateAsync("state-1");
        var result = await _sut.GetAsync("state-1");
        Assert.NotNull(result);
        Assert.Equal("state-1", result.StateToken);
        Assert.NotEmpty(result.ExpiresAt);
    }

    [Fact]
    public async Task CreateAsync_WithCodeVerifier_RoundTrips()
    {
        await _sut.CreateAsync("state-pkce", codeVerifier: "my-verifier-value");
        var result = await _sut.GetAsync("state-pkce");
        Assert.Equal("my-verifier-value", result!.CodeVerifier);
    }

    [Fact]
    public async Task CreateAsync_WithoutCodeVerifier_IsNull()
    {
        await _sut.CreateAsync("state-no-pkce");
        var result = await _sut.GetAsync("state-no-pkce");
        Assert.Null(result!.CodeVerifier);
    }

    [Fact]
    public async Task GetAsync_Expired_ReturnsNull()
    {
        // Write an expired row directly via context, bypassing CreateAsync TTL
        var (factory2, conn2) = EfCoreTestDb.CreateFactory();
        using var _ = conn2;
        await using var ctx = factory2.CreateDbContext();
        ctx.States.Add(new AuthStackId.AuthStack.Storage.EfCore.Entities.StateRow
        {
            StateToken = "state-expired",
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1).ToUnixTimeSeconds(),
            CreatedAt = DateTimeOffset.UtcNow.ToString("O")
        });
        await ctx.SaveChangesAsync();
        // Different factory — different in-memory DB — so GetAsync on _sut won't find it.
        // Use the same factory to confirm expiry filter.
        var store2 = new EfCoreStateStore(factory2);
        Assert.Null(await store2.GetAsync("state-expired"));
    }

    [Fact]
    public async Task DeleteAsync_RemovesState()
    {
        await _sut.CreateAsync("state-1");
        await _sut.DeleteAsync("state-1");
        Assert.Null(await _sut.GetAsync("state-1"));
    }

    [Fact]
    public async Task PendAsync_SetsEmailAndProvider()
    {
        await _sut.CreateAsync("state-1");
        await _sut.PendAsync("state-1", "google",
            new AuthStackUserInfo("user@example.com", "User Name", EmailVerification.VerifiedClaim, "subject-1"));
        var result = await _sut.GetAsync("state-1");
        Assert.Equal("user@example.com", result!.Email);
        Assert.Equal("User Name", result.Name);
        Assert.Equal("google", result.Provider);
        Assert.Equal(EmailVerification.VerifiedClaim, result.VerifiedBy);
        Assert.Equal("subject-1", result.Subject);
    }

    [Fact]
    public async Task CompleteAsync_SetsUserAndSession()
    {
        await _sut.CreateAsync("state-1");
        await _sut.CompleteAsync("state-1", "user-1", "session-1", "/dashboard");
        var result = await _sut.GetAsync("state-1");
        Assert.Equal("user-1", result!.UserId);
        Assert.Equal("session-1", result.SessionId);
        Assert.Equal("/dashboard", result.RedirectUrl);
    }

    [Fact]
    public async Task MarkEmailRevealedAsync_SetsFlag()
    {
        await _sut.CreateAsync("state-1");
        await _sut.MarkEmailRevealedAsync("state-1");
        var result = await _sut.GetAsync("state-1");
        Assert.True(result!.IsEmailRevealed);
    }

    [Fact]
    public async Task TryMarkStateJtiConsumedAsync_FirstCall_ReturnsTrue()
    {
        Assert.True(await _sut.TryMarkStateJtiConsumedAsync("jti-abc"));
    }

    [Fact]
    public async Task TryMarkStateJtiConsumedAsync_SecondCall_ReturnsFalse()
    {
        await _sut.TryMarkStateJtiConsumedAsync("jti-abc");
        Assert.False(await _sut.TryMarkStateJtiConsumedAsync("jti-abc"));
    }
}
