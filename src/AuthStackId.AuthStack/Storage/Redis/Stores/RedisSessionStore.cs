using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace AuthStackId.AuthStack.Storage.Redis.Stores;

internal class RedisSessionStore(
    IConnectionMultiplexer mux,
    IOptions<RedisOptions> options,
    IOptions<AuthStackOptions> authOptions) : IAuthStackSessionStore, IAuthStackSessionQuery
{
    private readonly IDatabase _db = mux.GetDatabase();
    private readonly string _prefix = options.Value.KeyPrefix;
    private readonly TimeSpan _tombstoneTtl = options.Value.RotationTombstoneTtl;
    private readonly int _sessionIdleMinutes = authOptions.Value.SessionIdleMinutes;

    // Lua CAS: atomically checks isRotated and sets it to true if not already rotated, recording which
    // session replaced it and when. Returns 1 if this caller won the race, 0 if already rotated or
    // session not found.
    private const string RotateScript = @"
local val = redis.call('GET', KEYS[1])
if val == false then return 0 end
local obj = cjson.decode(val)
if obj.isRotated then return 0 end
obj.isRotated = true
obj.successorSessionId = ARGV[1]
obj.rotatedAt = ARGV[2]
obj.expiresAt = ARGV[3]
redis.call('SET', KEYS[1], cjson.encode(obj), 'EX', ARGV[4])
return 1";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private string SessionKey(string sessionId) => $"{_prefix}session:{sessionId}";
    private string UserSessionsKey(string userId) => $"{_prefix}user_sessions:{userId}";

    public async Task<AuthStackSession> CreateAsync(string userId, string sessionId, string provider, string loginAt, string? credentialId = null)
    {
        var now = DateTimeOffset.UtcNow;
        var expiresAt = now.AddMinutes(_sessionIdleMinutes);
        var session = new AuthStackSession
        {
            SessionId = sessionId,
            UserId = userId,
            Provider = provider,
            LoginAt = loginAt,
            CredentialId = credentialId,
            ExpiresAt = expiresAt.ToString("O"),
            CreatedAt = now.ToString("O")
        };
        var json = JsonSerializer.Serialize(session, JsonOptions);
        var ttl = expiresAt - now;
        await _db.StringSetAsync(SessionKey(sessionId), json, ttl);
        await _db.SetAddAsync(UserSessionsKey(userId), sessionId);
        return session;
    }

    public async Task<AuthStackSession?> GetAsync(string sessionId)
    {
        var value = await _db.StringGetAsync(SessionKey(sessionId));
        if (value.IsNullOrEmpty) return null;
        var session = JsonSerializer.Deserialize<AuthStackSession>(value.ToString(), JsonOptions);
        if (session is null) return null;
        // Guard against Redis TTL lag — mirror the in-value expiry check used in other stores.
        return DateTimeOffset.Parse(session.ExpiresAt) > DateTimeOffset.UtcNow ? session : null;
    }

    public async Task<bool> MarkRotatedAsync(string sessionId, string successorSessionId)
    {
        var now = DateTimeOffset.UtcNow;
        var tombstone = now.Add(_tombstoneTtl);
        var result = await _db.ScriptEvaluateAsync(
            RotateScript,
            new RedisKey[] { SessionKey(sessionId) },
            new RedisValue[] { successorSessionId, now.ToString("O"), tombstone.ToString("O"), (long)_tombstoneTtl.TotalSeconds });
        return (int)result == 1;
    }

    public async Task DeleteAllForUserAsync(string userId)
    {
        var ids = await _db.SetMembersAsync(UserSessionsKey(userId));
        var batch = _db.CreateBatch();
        var tasks = ids.Select(id => batch.KeyDeleteAsync($"{_prefix}session:{id}")).ToList();
        tasks.Add(batch.KeyDeleteAsync(UserSessionsKey(userId)));
        batch.Execute();
        await Task.WhenAll(tasks);
    }

    public async Task DeleteAllForCredentialAsync(string userId, string credentialId)
    {
        // The user's session set names every session, tombstones included (the rotate script keeps a
        // tombstone's fields, credentialId among them). Read each, delete the ones this passkey made.
        var ids = await _db.SetMembersAsync(UserSessionsKey(userId));
        if (ids.Length == 0) return;

        var values = await _db.StringGetAsync(ids.Select(id => (RedisKey)SessionKey(id!)).ToArray());
        for (var i = 0; i < ids.Length; i++)
        {
            if (values[i].IsNullOrEmpty) continue;
            var session = JsonSerializer.Deserialize<AuthStackSession>(values[i].ToString(), JsonOptions);
            if (session?.CredentialId != credentialId) continue;
            await _db.KeyDeleteAsync(SessionKey(ids[i]!));
            await _db.SetRemoveAsync(UserSessionsKey(userId), ids[i]);
        }
    }

    public Task DeleteAsync(string sessionId) =>
        _db.KeyDeleteAsync(SessionKey(sessionId));

    public async Task<IReadOnlyList<AuthStackSession>> GetActiveSessionsAsync(string userId)
    {
        var ids = await _db.SetMembersAsync(UserSessionsKey(userId));
        if (ids.Length == 0) return [];

        var keys = ids.Select(id => (RedisKey)SessionKey(id!)).ToArray();
        var values = await _db.StringGetAsync(keys);

        var now = DateTimeOffset.UtcNow;
        var sessions = new List<AuthStackSession>();
        foreach (var value in values)
        {
            // A member with no key left is a tombstone or session GetAsync already lazily reaped
            // via its own TTL check — the set is best-effort membership, not the source of truth.
            if (value.IsNullOrEmpty) continue;
            var session = JsonSerializer.Deserialize<AuthStackSession>(value.ToString(), JsonOptions);
            if (session is null || session.IsRotated) continue;
            if (!DateTimeOffset.TryParse(session.ExpiresAt, out var expiresAt) || expiresAt <= now) continue;
            sessions.Add(session);
        }

        return sessions.OrderByDescending(s => s.LoginAt, StringComparer.Ordinal).ToList();
    }
}
