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

    // The user's index is a set of the hashes of their session ids (SecretKey), so "sign out
    // everywhere" can find them. These scripts keep it in step with the sessions. They read and delete
    // session keys named by the index, so a Redis node must hold both: Redis Cluster would put them in
    // different slots.

    // KEYS[1] session key, KEYS[2] the user's index. ARGV: session json, ttl (s), session id hash, key prefix.
    // Stores the session and indexes it in one step, so no session is ever live without being indexed,
    // and drops every id whose session is gone: deleted, expired, or a rotation tombstone that has
    // run out. The index lasts the idle timeout from the newest session, so no session outlives it.
    private const string CreateScript = @"
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
for _, id in ipairs(redis.call('SMEMBERS', KEYS[2])) do
  if redis.call('EXISTS', ARGV[4] .. 'session:' .. id) == 0 then redis.call('SREM', KEYS[2], id) end
end
redis.call('SADD', KEYS[2], ARGV[3])
redis.call('EXPIRE', KEYS[2], ARGV[2])
return 1";

    // KEYS[1] session key. ARGV: key prefix, session id hash. Deletes the session and takes its id
    // out of its user's index. A session already gone has no user to look up: its id leaves the index with
    // the next create.
    private const string DeleteScript = @"
local value = redis.call('GET', KEYS[1])
if value then
  local userId = cjson.decode(value).userId
  if userId then redis.call('SREM', ARGV[1] .. 'user_sessions:' .. userId, ARGV[2]) end
  redis.call('DEL', KEYS[1])
end
return 1";

    // KEYS[1] the user's index. ARGV: key prefix. Deletes every session in the index, rotation
    // tombstones included, and the index. One step, so a session created meanwhile is either deleted
    // or left in the index, never left live without it.
    private const string DeleteAllScript = @"
for _, id in ipairs(redis.call('SMEMBERS', KEYS[1])) do
  redis.call('DEL', ARGV[1] .. 'session:' .. id)
end
redis.call('DEL', KEYS[1])
return 1";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    // A key never holds the session id, which is the refresh cookie (see SecretKey). The index holds the
    // hashes, so SessionKeyOf names a session from what the index lists.
    private string SessionKey(string sessionId) => SessionKeyOf(SecretKey.Of(sessionId));
    private string SessionKeyOf(string sessionIdHash) => $"{_prefix}session:{sessionIdHash}";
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
        await _db.ScriptEvaluateAsync(
            CreateScript,
            [SessionKey(sessionId), UserSessionsKey(userId)],
            [JsonSerializer.Serialize(session, JsonOptions), _sessionIdleMinutes * 60L, SecretKey.Of(sessionId), _prefix]);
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

    public Task DeleteAllForUserAsync(string userId) =>
        _db.ScriptEvaluateAsync(DeleteAllScript, [UserSessionsKey(userId)], [_prefix]);

    public async Task DeleteAllForCredentialAsync(string userId, string credentialId)
    {
        // The user's session set names every session, tombstones included (the rotate script keeps a
        // tombstone's fields, credentialId among them). Read each, delete the ones this passkey made.
        var ids = await _db.SetMembersAsync(UserSessionsKey(userId));
        if (ids.Length == 0) return;

        var values = await _db.StringGetAsync(ids.Select(id => (RedisKey)SessionKeyOf(id!)).ToArray());
        for (var i = 0; i < ids.Length; i++)
        {
            if (values[i].IsNullOrEmpty) continue;
            var session = JsonSerializer.Deserialize<AuthStackSession>(values[i].ToString(), JsonOptions);
            if (session?.CredentialId != credentialId) continue;
            await _db.KeyDeleteAsync(SessionKeyOf(ids[i]!));
            await _db.SetRemoveAsync(UserSessionsKey(userId), ids[i]);
        }
    }

    public Task DeleteAsync(string sessionId) =>
        _db.ScriptEvaluateAsync(DeleteScript, [SessionKey(sessionId)], [_prefix, SecretKey.Of(sessionId)]);

    public async Task<IReadOnlyList<AuthStackSession>> GetActiveSessionsAsync(string userId)
    {
        var ids = await _db.SetMembersAsync(UserSessionsKey(userId));
        if (ids.Length == 0) return [];

        var keys = ids.Select(id => (RedisKey)SessionKeyOf(id!)).ToArray();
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
