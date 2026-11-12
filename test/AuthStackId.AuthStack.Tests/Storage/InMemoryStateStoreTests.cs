using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.InMemory;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>What only the in-memory state store does: its cap on entries and its pruning. The behaviour
/// every store shares is in <see cref="StateStoreContractTests"/>.</summary>
public class InMemoryStateStoreTests
{
    private static readonly int MaxCapacity = (int)typeof(InMemoryStateStore)
        .GetField("MaxCapacity", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!
        .GetValue(null)!;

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
    public async Task A_save_past_the_cap_on_live_states_is_refused()
    {
        for (var i = 0; i < MaxCapacity; i++)
            await _sut.SaveSignInAsync($"nonce-{i}", new CompletedSignIn("user-1", $"session-{i}", null));

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => _sut.SaveCodeVerifierAsync("one-too-many", "verifier"));
    }

    [Fact]
    public async Task Expired_states_make_room_under_the_cap()
    {
        var clock = new TestTimeProvider();
        var sut = new InMemoryStateStore(clock);
        for (var i = 0; i < MaxCapacity; i++)
            await sut.SaveSignInAsync($"nonce-{i}", new CompletedSignIn("user-1", $"session-{i}", null));

        clock.Advance(TimeSpan.FromMinutes(11));

        await sut.SaveCodeVerifierAsync("after-they-expired", "verifier");
        Assert.Equal("verifier", await sut.TakeCodeVerifierAsync("after-they-expired"));
    }
}
