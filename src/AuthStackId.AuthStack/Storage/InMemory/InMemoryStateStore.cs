using System.Collections.Concurrent;
using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage.InMemory;

public class InMemoryStateStore : IAuthStackStateStore
{
    private const int TtlMinutes = 10;
    // The state token's lifetime: an id only has to be remembered while its token could be replayed.
    private const int JtiTtlMinutes = 5;
    // Hard cap on live state entries. Without a bound, an unauthenticated caller can fill the
    // dictionary unboundedly. Expired entries are pruned before each save so legitimate
    // traffic never hits the cap under normal load.
    private const int MaxCapacity = 1_000;

    private readonly TimeProvider _time;
    // One dictionary for all five kinds, each under its own prefix (StateKeys), so the cap counts them all.
    private readonly ConcurrentDictionary<string, Entry> _states = new();
    private readonly ConcurrentDictionary<string, long> _consumedJtis = new();

    public InMemoryStateStore() : this(TimeProvider.System)
    {
    }

    /// <param name="time">The clock expiry is read from. Tests pass one they can move on.</param>
    internal InMemoryStateStore(TimeProvider time) => _time = time;

    public Task SaveCodeVerifierAsync(string stateId, string codeVerifier) =>
        SaveAsync(StateKeys.CodeVerifier + stateId, codeVerifier);

    public Task<string?> TakeCodeVerifierAsync(string stateId) =>
        Task.FromResult(Take<string>(StateKeys.CodeVerifier + stateId));

    public Task SaveSamlRequestAsync(string requestId, PendingSamlRequest request) =>
        SaveAsync(StateKeys.SamlRequest + requestId, request);

    public Task<PendingSamlRequest?> TakeSamlRequestAsync(string requestId) =>
        Task.FromResult(Take<PendingSamlRequest>(StateKeys.SamlRequest + requestId));

    public Task SaveSignInAsync(string key, CompletedSignIn signIn) =>
        SaveAsync(StateKeys.SignIn + key, signIn);

    public Task<CompletedSignIn?> TakeSignInAsync(string key) =>
        Task.FromResult(Take<CompletedSignIn>(StateKeys.SignIn + key));

    public Task SaveExtensionSignInAsync(string key, CompletedSignIn signIn) =>
        SaveAsync(StateKeys.ExtensionSignIn + key, signIn);

    public Task<CompletedSignIn?> TakeExtensionSignInAsync(string key) =>
        Task.FromResult(Take<CompletedSignIn>(StateKeys.ExtensionSignIn + key));

    public Task SaveRegistrationAsync(string key, PendingRegistration registration) =>
        SaveAsync(StateKeys.Registration + key, registration);

    public Task<PendingRegistration?> GetRegistrationAsync(string key)
    {
        var storedKey = StateKeys.Registration + key;
        if (!_states.TryGetValue(storedKey, out var entry))
            return Task.FromResult<PendingRegistration?>(null);

        if (IsExpired(entry))
        {
            _states.TryRemove(new KeyValuePair<string, Entry>(storedKey, entry));
            return Task.FromResult<PendingRegistration?>(null);
        }

        return Task.FromResult(entry.Value as PendingRegistration);
    }

    public Task MarkEmailRevealedAsync(string key)
    {
        var storedKey = StateKeys.Registration + key;
        // Records are immutable, so the entry is swapped. A swap that loses to a take or another mark
        // reads again: the registration is gone, or already marked.
        while (_states.TryGetValue(storedKey, out var entry)
               && entry.Value is PendingRegistration { IsEmailRevealed: false } registration
               && !IsExpired(entry))
        {
            if (_states.TryUpdate(storedKey, entry with { Value = registration with { IsEmailRevealed = true } }, entry))
                break;
        }
        return Task.CompletedTask;
    }

    public Task<PendingRegistration?> TakeRegistrationAsync(string key) =>
        Task.FromResult(Take<PendingRegistration>(StateKeys.Registration + key));

    public Task<bool> TryMarkStateJtiConsumedAsync(string jti)
    {
        // TryAdd is lock-free and atomic: only one caller wins the race, all others get false.
        var now = _time.GetUtcNow();

        // A consumed id only has to be remembered while its token could still be replayed. Without
        // this the dictionary kept every id for the life of the process.
        var nowUnix = now.ToUnixTimeSeconds();
        foreach (var (consumed, expiry) in _consumedJtis)
        {
            if (expiry < nowUnix)
                _consumedJtis.TryRemove(consumed, out _);
        }

        var expiryUnix = now.AddMinutes(JtiTtlMinutes).ToUnixTimeSeconds();
        return Task.FromResult(_consumedJtis.TryAdd(jti, expiryUnix));
    }

    private Task SaveAsync(string storedKey, object value)
    {
        PurgeExpiredStates();

        if (_states.Count >= MaxCapacity)
            throw new InvalidOperationException("State store capacity exceeded. Too many pending auth flows.");

        // The key is a secret (a nonce, or derived from one), so the message doesn't carry it.
        if (!_states.TryAdd(storedKey, new Entry(value, _time.GetUtcNow().AddMinutes(TtlMinutes))))
            throw new InvalidOperationException("A state with this key already exists. Possible duplicate or replay attempt.");

        return Task.CompletedTask;
    }

    private T? Take<T>(string storedKey) where T : class
    {
        // TryRemove hands the entry to exactly one caller; the others find nothing.
        if (!_states.TryRemove(storedKey, out var entry) || IsExpired(entry))
            return null;

        return entry.Value as T;
    }

    // Evicts entries whose expiry has passed. Called before each save so legitimate traffic never
    // hits MaxCapacity under normal load. The O(n) scan is acceptable — the dictionary is bounded and
    // this runs infrequently relative to request volume.
    private void PurgeExpiredStates()
    {
        foreach (var entry in _states)
        {
            if (IsExpired(entry.Value))
                _states.TryRemove(entry);
        }
    }

    private bool IsExpired(Entry entry) => entry.ExpiresAt <= _time.GetUtcNow();

    /// <summary>A code verifier, a <see cref="PendingSamlRequest"/>, a <see cref="CompletedSignIn"/> or a
    /// <see cref="PendingRegistration"/>, with the moment it expires.</summary>
    private sealed record Entry(object Value, DateTimeOffset ExpiresAt);
}
