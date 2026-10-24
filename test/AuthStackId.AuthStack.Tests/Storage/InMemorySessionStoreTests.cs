using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Storage.InMemory;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Storage;

public class InMemorySessionStoreTests
{
    private readonly InMemorySessionStore _sut = new(Options.Create(new AuthStackOptions
    {
        SessionIdleMinutes = 43200 // 30 days
    }));

    private static string LoginAt() => DateTimeOffset.UtcNow.ToString("O");

    [Fact]
    public async Task CreateAsync_ReturnsSessionWithExpiry()
    {
        var session = await _sut.CreateAsync("user-1", "session-id-1", "google", LoginAt());

        Assert.Equal("session-id-1", session.SessionId);
        Assert.Equal("user-1", session.UserId);
        Assert.Equal("google", session.Provider);
        Assert.NotEmpty(session.ExpiresAt);
        Assert.NotEmpty(session.LoginAt);

        // Idle window should extend ~43200 minutes from now
        var expiry = DateTimeOffset.Parse(session.ExpiresAt);
        Assert.True(expiry > DateTimeOffset.UtcNow.AddMinutes(43190));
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
        await _sut.CreateAsync("user-1", "session-id-1", "github", LoginAt());

        var result = await _sut.GetAsync("session-id-1");
        Assert.NotNull(result);
        Assert.Equal("session-id-1", result.SessionId);
        Assert.Equal("user-1", result.UserId);
        Assert.Equal("github", result.Provider);
    }

    [Fact]
    public async Task DeleteAsync_RemovesSession()
    {
        await _sut.CreateAsync("user-1", "session-id-1", "microsoft", LoginAt());
        await _sut.DeleteAsync("session-id-1");

        var result = await _sut.GetAsync("session-id-1");
        Assert.Null(result);
    }

    [Fact]
    public async Task DeleteAsync_NonExistent_DoesNotThrow()
    {
        await _sut.DeleteAsync("unknown"); // should not throw
    }

    [Fact]
    public async Task CreateAsync_LoginAt_IsRoundTripped()
    {
        var loginAt = DateTimeOffset.UtcNow.AddHours(-2).ToString("O");
        var session = await _sut.CreateAsync("user-1", "session-id-1", "google", loginAt);

        // LoginAt must survive storage so /refresh can enforce the absolute cap.
        Assert.Equal(loginAt, session.LoginAt);
        var retrieved = await _sut.GetAsync("session-id-1");
        Assert.Equal(loginAt, retrieved!.LoginAt);
    }

    [Fact]
    public async Task CreateAsync_CredentialId_IsRoundTrippedAndKeptOnTheTombstone()
    {
        await _sut.CreateAsync("user-1", "session-1", "passkey", LoginAt(), "cred-1");
        await _sut.CreateAsync("user-1", "session-2", "google", LoginAt());

        await _sut.MarkRotatedAsync("session-1", "session-1b");

        Assert.Equal("cred-1", (await _sut.GetAsync("session-1"))!.CredentialId);
        Assert.Null((await _sut.GetAsync("session-2"))!.CredentialId);
    }

    [Fact]
    public async Task DeleteAllForCredentialAsync_RemovesItsSessionsAndTombstonesOnly()
    {
        await _sut.CreateAsync("user-1", "session-rotated", "passkey", LoginAt(), "cred-1");
        await _sut.MarkRotatedAsync("session-rotated", "session-live");
        await _sut.CreateAsync("user-1", "session-live", "passkey", LoginAt(), "cred-1");
        await _sut.CreateAsync("user-1", "session-other-passkey", "passkey", LoginAt(), "cred-2");
        await _sut.CreateAsync("user-1", "session-google", "google", LoginAt());
        await _sut.CreateAsync("user-2", "session-other-user", "passkey", LoginAt(), "cred-1");

        await _sut.DeleteAllForCredentialAsync("user-1", "cred-1");

        Assert.Null(await _sut.GetAsync("session-rotated"));
        Assert.Null(await _sut.GetAsync("session-live"));
        Assert.NotNull(await _sut.GetAsync("session-other-passkey"));
        Assert.NotNull(await _sut.GetAsync("session-google"));
        // The user scope is part of the match: a credential ID is never shared, but the store
        // doesn't rely on that.
        Assert.NotNull(await _sut.GetAsync("session-other-user"));
    }

    [Fact]
    public async Task GetActiveSessionsAsync_ExcludesOtherUsersRotatedAndExpired()
    {
        await _sut.CreateAsync("user-1", "session-live", "google", LoginAt());
        var rotated = await _sut.CreateAsync("user-1", "session-rotated", "google", LoginAt());
        await _sut.MarkRotatedAsync("session-rotated", "session-live");
        await _sut.CreateAsync("user-2", "session-other-user", "google", LoginAt());

        var active = await _sut.GetActiveSessionsAsync("user-1");

        Assert.Equal(["session-live"], active.Select(s => s.SessionId));
    }

    [Fact]
    public async Task GetActiveSessionsAsync_NewestFirst()
    {
        var now = DateTimeOffset.UtcNow;
        await _sut.CreateAsync("user-1", "session-older", "google", now.AddMinutes(-5).ToString("O"));
        await _sut.CreateAsync("user-1", "session-newer", "google", now.ToString("O"));

        var active = await _sut.GetActiveSessionsAsync("user-1");

        Assert.Equal(["session-newer", "session-older"], active.Select(s => s.SessionId));
    }

    [Fact]
    public async Task GetActiveSessionsAsync_NoSessions_ReturnsEmpty()
    {
        var active = await _sut.GetActiveSessionsAsync("nobody");
        Assert.Empty(active);
    }
}
