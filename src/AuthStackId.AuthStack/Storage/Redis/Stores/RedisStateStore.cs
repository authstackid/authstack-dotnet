using System.Text.Json;
using System.Text.Json.Serialization;
using AuthStackId.AuthStack.Models;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace AuthStackId.AuthStack.Storage.Redis.Stores;

internal class RedisStateStore(
    IConnectionMultiplexer mux,
    IOptions<RedisOptions> options) : IAuthStackStateStore
{
    private readonly IDatabase _db = mux.GetDatabase();
    private readonly string _prefix = options.Value.KeyPrefix;

    private static readonly TimeSpan StateTtl = TimeSpan.FromMinutes(10);
    // The state token's lifetime.
    private static readonly TimeSpan JtiTtl = TimeSpan.FromMinutes(5);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        // Write EmailVerification as its name, matching how the other stores persist it. As an
        // ordinal, reordering the enum would silently change what an in-flight state means.
        Converters = { new JsonStringEnumConverter() }
    };

    // A state's key is a nonce a browser redeems for a sign-in, or derived from one, so the Redis key
    // holds its hash (SecretKey), taken with the prefix of its kind so the kinds never meet (StateKeys).
    // The jti is no secret: it is a claim of the state JWT, and names nothing by itself.
    private string StateKey(string storedKey) => $"{_prefix}state:{SecretKey.Of(storedKey)}";
    private string JtiKey(string jti) => $"{_prefix}jti:{jti}";

    public Task SaveCodeVerifierAsync(string stateId, string codeVerifier) =>
        SaveAsync(StateKeys.CodeVerifier + stateId, codeVerifier);

    public Task<string?> TakeCodeVerifierAsync(string stateId) =>
        TakeAsync<string>(StateKeys.CodeVerifier + stateId);

    public Task SaveSamlRequestAsync(string requestId, PendingSamlRequest request) =>
        SaveAsync(StateKeys.SamlRequest + requestId, request);

    public Task<PendingSamlRequest?> TakeSamlRequestAsync(string requestId) =>
        TakeAsync<PendingSamlRequest>(StateKeys.SamlRequest + requestId);

    public Task SaveSignInAsync(string key, CompletedSignIn signIn) =>
        SaveAsync(StateKeys.SignIn + key, signIn);

    public Task<CompletedSignIn?> TakeSignInAsync(string key) =>
        TakeAsync<CompletedSignIn>(StateKeys.SignIn + key);

    public Task SaveExtensionSignInAsync(string key, CompletedSignIn signIn) =>
        SaveAsync(StateKeys.ExtensionSignIn + key, signIn);

    public Task<CompletedSignIn?> TakeExtensionSignInAsync(string key) =>
        TakeAsync<CompletedSignIn>(StateKeys.ExtensionSignIn + key);

    public Task SaveRegistrationAsync(string key, PendingRegistration registration) =>
        SaveAsync(StateKeys.Registration + key, registration);

    public async Task<PendingRegistration?> GetRegistrationAsync(string key) =>
        Live(Read<PendingRegistration>(await _db.StringGetAsync(StateKey(StateKeys.Registration + key))));

    public async Task MarkEmailRevealedAsync(string key)
    {
        var redisKey = StateKey(StateKeys.Registration + key);
        var stored = Read<PendingRegistration>(await _db.StringGetAsync(redisKey));
        if (stored is null || Live(stored) is not { } registration) return;

        // Written back with what is left of its lifetime, not a fresh one, and only while the key is
        // there: a take between the read and this write would otherwise be undone.
        var left = stored.ExpiresAt - DateTimeOffset.UtcNow;
        if (left <= TimeSpan.Zero) return;
        await _db.StringSetAsync(
            redisKey,
            JsonSerializer.Serialize(stored with { Value = registration with { IsEmailRevealed = true } }, JsonOptions),
            left,
            When.Exists);
    }

    public Task<PendingRegistration?> TakeRegistrationAsync(string key) =>
        TakeAsync<PendingRegistration>(StateKeys.Registration + key);

    public async Task<bool> TryMarkStateJtiConsumedAsync(string jti) =>
        await _db.StringSetAsync(JtiKey(jti), "1", JtiTtl, When.NotExists);

    private async Task SaveAsync<T>(string storedKey, T value) where T : class =>
        await _db.StringSetAsync(
            StateKey(storedKey),
            JsonSerializer.Serialize(new Stored<T>(value, DateTimeOffset.UtcNow.Add(StateTtl)), JsonOptions),
            StateTtl);

    private async Task<T?> TakeAsync<T>(string storedKey) where T : class =>
        // GETDEL reads and deletes in one command, so only the first caller gets the value.
        // Requires Redis 6.2+, as the magic link store does.
        Live(Read<T>(await _db.StringGetDeleteAsync(StateKey(storedKey))));

    private static Stored<T>? Read<T>(RedisValue value) where T : class =>
        value.IsNullOrEmpty ? null : JsonSerializer.Deserialize<Stored<T>>(value.ToString(), JsonOptions);

    // The expiry kept in the value is checked as well as the key's own TTL, so a value never outlives
    // its 10 minutes, however the key's TTL was set.
    private static T? Live<T>(Stored<T>? stored) where T : class =>
        stored is not null && stored.ExpiresAt > DateTimeOffset.UtcNow ? stored.Value : null;

    /// <summary>A state as Redis keeps it: the value of its kind, and when it expires.</summary>
    internal sealed record Stored<T>(T Value, DateTimeOffset ExpiresAt) where T : class;
}
