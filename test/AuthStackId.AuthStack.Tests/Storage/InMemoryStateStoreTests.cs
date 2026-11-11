using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage.InMemory;

namespace AuthStackId.AuthStack.Tests.Storage;

public class InMemoryStateStoreTests
{
    private readonly InMemoryStateStore _sut = new();

    [Fact]
    public async Task TryMarkStateJtiConsumedAsync_ForgetsAnIdOnceItsTokenCouldNoLongerBeReplayed()
    {
        // An id only has to be remembered while its token is valid. Without pruning, the set kept every
        // id for the life of the process.
        var consumed = (System.Collections.Concurrent.ConcurrentDictionary<string, long>)typeof(InMemoryStateStore)
            .GetField("_consumedJtis", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .GetValue(_sut)!;
        consumed["old-jti"] = DateTimeOffset.UtcNow.AddMinutes(-1).ToUnixTimeSeconds();
        consumed["live-jti"] = DateTimeOffset.UtcNow.AddMinutes(1).ToUnixTimeSeconds();

        Assert.True(await _sut.TryMarkStateJtiConsumedAsync("new-jti"));

        Assert.DoesNotContain("old-jti", consumed.Keys);
        Assert.Contains("live-jti", consumed.Keys);
        Assert.Contains("new-jti", consumed.Keys);
        Assert.False(await _sut.TryMarkStateJtiConsumedAsync("live-jti"));
    }

    [Fact]
    public async Task GetAsync_NonExistent_ReturnsNull()
    {
        var result = await _sut.GetAsync("unknown");
        Assert.Null(result);
    }

    [Fact]
    public async Task CreateAndGetAsync_ReturnsPendingState()
    {
        await _sut.CreateAsync("state-token-1");

        var result = await _sut.GetAsync("state-token-1");
        Assert.NotNull(result);
        Assert.Equal("state-token-1", result.StateToken);
        Assert.Null(result.UserId);
        Assert.Null(result.SessionId);
        Assert.True(result.Ttl > DateTimeOffset.UtcNow.ToUnixTimeSeconds());
    }

    [Fact]
    public async Task CompleteAsync_SetsUserIdAndSessionId()
    {
        await _sut.CreateAsync("state-token-1");
        await _sut.CompleteAsync("state-token-1", "user-1", "session-id-abc");

        var result = await _sut.GetAsync("state-token-1");
        Assert.Equal("user-1", result!.UserId);
        Assert.Equal("session-id-abc", result.SessionId);
    }

    [Fact]
    public async Task CompleteAsync_NonExistent_DoesNotThrow()
    {
        await _sut.CompleteAsync("unknown", "user-1", "session-id-abc"); // should not throw
    }

    [Fact]
    public async Task DeleteAsync_RemovesState()
    {
        await _sut.CreateAsync("state-token-1");
        await _sut.DeleteAsync("state-token-1");

        var result = await _sut.GetAsync("state-token-1");
        Assert.Null(result);
    }

    [Fact]
    public async Task PendAsync_SetsRegistrationFields()
    {
        await _sut.CreateAsync("state-token-1");
        await _sut.PendAsync("state-token-1", "google", Verified("user@example.com", "User Name"));

        var result = await _sut.GetAsync("state-token-1");
        Assert.Equal("user@example.com", result!.Email);
        Assert.Equal("User Name", result.Name);
        Assert.Equal("google", result.Provider);
        Assert.Null(result.UserId);
        Assert.Null(result.SessionId);
    }

    [Fact]
    public async Task PendAsync_carries_the_verification_basis_and_subject()
    {
        await _sut.CreateAsync("state-token-1");
        await _sut.PendAsync("state-token-1", "google", Verified("user@example.com", "User Name"));

        var result = await _sut.GetAsync("state-token-1");
        Assert.Equal(EmailVerification.VerifiedClaim, result!.VerifiedBy);
        Assert.Equal("subject-1", result.Subject);
    }

    [Fact]
    public async Task PendAsync_NonExistent_DoesNotThrow()
    {
        await _sut.PendAsync("unknown", "google", Verified("user@example.com", null)); // should not throw
    }

    private static AuthStackUserInfo Verified(string email, string? name) =>
        new(email, name ?? string.Empty, EmailVerification.VerifiedClaim, "subject-1");

    [Fact]
    public async Task MarkEmailRevealedAsync_SetsFlag()
    {
        await _sut.CreateAsync("state-token-1");
        await _sut.PendAsync("state-token-1", "google", Verified("user@example.com", "User"));

        await _sut.MarkEmailRevealedAsync("state-token-1");

        var result = await _sut.GetAsync("state-token-1");
        Assert.True(result!.IsEmailRevealed);
    }

    [Fact]
    public async Task MarkEmailRevealedAsync_NonExistent_DoesNotThrow()
    {
        await _sut.MarkEmailRevealedAsync("does-not-exist"); // should not throw
    }

    [Fact]
    public async Task CreateAsync_AtCapacity_Throws()
    {
        // Fill to capacity — uses reflection to get MaxCapacity constant
        var maxCapacity = (int)typeof(InMemoryStateStore)
            .GetField("MaxCapacity", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!
            .GetValue(null)!;

        for (var i = 0; i < maxCapacity; i++)
            await _sut.CreateAsync($"token-{i}");

        await Assert.ThrowsAsync<InvalidOperationException>(() => _sut.CreateAsync("overflow-token"));
    }

    [Fact]
    public async Task CreateAsync_WithCodeVerifier_PersistedAndReturned()
    {
        await _sut.CreateAsync("state-pkce", "verifier-abc");

        var result = await _sut.GetAsync("state-pkce");
        Assert.Equal("verifier-abc", result!.CodeVerifier);
    }

    [Fact]
    public async Task CreateAsync_WithoutCodeVerifier_CodeVerifierIsNull()
    {
        await _sut.CreateAsync("state-no-pkce");

        var result = await _sut.GetAsync("state-no-pkce");
        Assert.Null(result!.CodeVerifier);
    }

    [Fact]
    public async Task GetAsync_AfterTtlExpiry_ReturnsNull()
    {
        // Create a state token and then manually expire it by overwriting it
        // via the private field — we do this through the public API: create, complete,
        // then leverage a subclass that injects a past TTL.
        var sut = new ExpiredAuthStateStore();
        await sut.CreateAsync("expired-token");

        var result = await sut.GetAsync("expired-token");
        Assert.Null(result);
    }
}

/// <summary>Test-only subclass that creates auth states with an already-past TTL.</summary>
file class ExpiredAuthStateStore : InMemoryStateStore
{
    public new Task CreateAsync(string stateToken, string? codeVerifier = null)
    {
        // Use reflection to inject a state with a TTL in the past
        var statesField = typeof(InMemoryStateStore)
            .GetField("_states", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!;
        var states = (System.Collections.Concurrent.ConcurrentDictionary<string, AuthStackId.AuthStack.Models.AuthStackState>)statesField.GetValue(this)!;
        states[stateToken] = new AuthStackId.AuthStack.Models.AuthStackState
        {
            StateToken = stateToken,
            Ttl = DateTimeOffset.UtcNow.AddMinutes(-1).ToUnixTimeSeconds(), // already expired
            CreatedAt = DateTimeOffset.UtcNow.ToString("O")
        };
        return Task.CompletedTask;
    }
}
