using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.Dynamo.Entities;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Storage.Dynamo;

internal class DynamoSessionStore(DynamoAuthDb db, IOptions<AuthStackOptions> options) : IAuthStackSessionStore, IAuthStackSessionQuery
{
    private readonly int _sessionIdleMinutes = options.Value.SessionIdleMinutes;

    public async Task<AuthStackSession> CreateAsync(string userId, string sessionId, string provider, string loginAt, string? credentialId = null)
    {
        var expiresAt = DateTimeOffset.UtcNow.AddMinutes(_sessionIdleMinutes);
        var AuthStackSession = new AuthStackSession
        {
            SessionId = sessionId,
            UserId = userId,
            Provider = provider,
            LoginAt = loginAt,
            CredentialId = credentialId,
            ExpiresAt = expiresAt.ToString("O"),
            CreatedAt = DateTimeOffset.UtcNow.ToString("O")
        };
        await db.SaveAsync(ToEntity(AuthStackSession, expiresAt));
        return AuthStackSession;
    }

    public async Task<AuthStackSession?> GetAsync(string sessionId)
    {
        var entity = await db.GetAsync<SessionEntity>(sessionId);
        return entity is null ? null : ToModel(entity);
    }

    public async Task<bool> MarkRotatedAsync(string sessionId, string successorSessionId)
    {
        // Conditional UpdateItem: succeeds only if the session exists and has not already been rotated.
        // Two concurrent /refresh calls race here — one wins the condition (returns true) and owns
        // the rotation; the other catches ConditionalCheckFailedException (returns false), re-reads the
        // tombstone this call just wrote, and forwards to successorSessionId within the grace window
        // instead of a bare 401. This prevents the double-session creation race described in RFC 6819
        // §5.2.2.3 while still letting a legitimate race converge on one live session.
        try
        {
            var rotatedAt = DateTimeOffset.UtcNow;
            await db.RawClient.UpdateItemAsync(new UpdateItemRequest
            {
                TableName = $"{db.TablePrefix}authstack-sessions",
                Key = new Dictionary<string, AttributeValue>
                {
                    ["sessionId"] = new AttributeValue { S = sessionId }
                },
                UpdateExpression = "SET isRotated = :t, successorSessionId = :succ, rotatedAt = :rot, expiresAt = :exp, #ttl = :ttl",
                // Allow both: explicitly-false isRotated and absent isRotated (newly created sessions)
                // attribute_not_exists(isRotated): unrotated sessions have no isRotated attribute.
                // Avoids any type comparison, so SDK bool serialization changes can't break this.
                ConditionExpression = "attribute_exists(sessionId) AND attribute_not_exists(isRotated)",
                ExpressionAttributeNames = new Dictionary<string, string>
                {
                    // ttl is a DynamoDB reserved word, so it must be aliased
                    ["#ttl"] = "ttl"
                },
                ExpressionAttributeValues = new Dictionary<string, AttributeValue>
                {
                    [":t"] = new AttributeValue { BOOL = true },
                    [":succ"] = new AttributeValue { S = successorSessionId },
                    [":rot"] = new AttributeValue { S = rotatedAt.ToString("O") },
                    [":exp"] = new AttributeValue { S = rotatedAt.AddMinutes(5).ToString("O") },
                    [":ttl"] = new AttributeValue { N = rotatedAt.AddMinutes(5).ToUnixTimeSeconds().ToString() }
                }
            });
            return true;
        }
        catch (ConditionalCheckFailedException)
        {
            return false;
        }
    }

    public async Task DeleteAllForUserAsync(string userId)
    {
        // Queries the userId-index GSI to enumerate all sessions (live + tombstones) for this user.
        var sessions = await db.QueryIndexAsync<SessionEntity>("userId-index", "userId", userId);
        foreach (var s in sessions)
            await db.DeleteAsync<SessionEntity>(s.SessionId);
    }

    public async Task DeleteAllForCredentialAsync(string userId, string credentialId)
    {
        // The user's sessions come from the userId-index GSI, so no index of its own is needed. A
        // tombstone keeps the credentialId (MarkRotatedAsync only sets attributes), so it goes too.
        var sessions = await db.QueryIndexAsync<SessionEntity>("userId-index", "userId", userId);
        foreach (var s in sessions.Where(s => s.CredentialId == credentialId))
            await db.DeleteAsync<SessionEntity>(s.SessionId);
    }

    public Task DeleteAsync(string sessionId) =>
        db.DeleteAsync<SessionEntity>(sessionId);

    public async Task<IReadOnlyList<AuthStackSession>> GetActiveSessionsAsync(string userId)
    {
        var now = DateTimeOffset.UtcNow;
        var sessions = await db.QueryIndexAsync<SessionEntity>("userId-index", "userId", userId);
        return sessions
            .Where(e => e.IsRotated != true
                && DateTimeOffset.TryParse(e.ExpiresAt, out var expiresAt) && expiresAt > now)
            .Select(ToModel)
            .OrderByDescending(s => s.LoginAt, StringComparer.Ordinal)
            .ToList();
    }

    private static AuthStackSession ToModel(SessionEntity e) => new()
    {
        SessionId = e.SessionId,
        UserId = e.UserId,
        Provider = e.Provider,
        LoginAt = e.LoginAt,
        CredentialId = e.CredentialId,
        ExpiresAt = e.ExpiresAt,
        CreatedAt = e.CreatedAt,
        IsRotated = e.IsRotated ?? false,
        SuccessorSessionId = e.SuccessorSessionId,
        RotatedAt = e.RotatedAt,
    };

    private static SessionEntity ToEntity(AuthStackSession s, DateTimeOffset expiresAt) => new()
    {
        SessionId = s.SessionId,
        UserId = s.UserId,
        Provider = s.Provider,
        LoginAt = s.LoginAt,
        CredentialId = s.CredentialId,
        ExpiresAt = s.ExpiresAt,
        CreatedAt = s.CreatedAt,
        IsRotated = s.IsRotated ? true : null,
        SuccessorSessionId = s.SuccessorSessionId,
        RotatedAt = s.RotatedAt,
        Ttl = expiresAt.ToUnixTimeSeconds(),
    };
}
