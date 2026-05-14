using System.Security.Cryptography;
using System.Text;
using Amazon.DynamoDBv2.Model;
using Codesense.AuthStack.Models;
using Codesense.AuthStack.Storage.Dynamo.Entities;

namespace Codesense.AuthStack.Storage.Dynamo;

internal class DynamoIdentityStore(DynamoAuthDb db) : IAuthStackIdentityStore
{
    public async Task<AuthStackIdentity?> GetAsync(string userId)
    {
        var entity = await db.GetAsync<IdentityEntity>(userId);
        return entity is null ? null : ToModel(entity);
    }

    public async Task<AuthStackIdentity?> GetByEmailAsync(string email)
    {
        // Normalize before querying so the GSI lookup matches the lowercase value stored at write time.
        var results = await db.QueryIndexAsync<IdentityEntity>("email-index", "email", email.ToLowerInvariant());
        var entity = results.FirstOrDefault();
        return entity is null ? null : ToModel(entity);
    }

    public Task SaveAsync(AuthStackIdentity AuthStackIdentity) =>
        db.SaveAsync(ToEntity(AuthStackIdentity));
    
    public async Task<AuthStackIdentity> CreateAsync(AuthStackIdentity identity)
    {
        var normalizedEmail = identity.Email.ToLowerInvariant();

        // SHA-256 hash of the email guards the sentinel partition key against PII exposure
        // in CloudTrail logs and DynamoDB Streams. See the sentinel comment block below.
        var emailHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalizedEmail))).ToLowerInvariant();

        // "uhash#" sentinel reserves the email atomically within the users table.
        // TransactWriteItems with attribute_not_exists ensures only one concurrent registration wins.
        var sentinelKey = "uhash#" + emailHash;
        var usersTable = db.TablePrefix + "users";

        try
        {
            await db.RawClient.TransactWriteItemsAsync(new TransactWriteItemsRequest
            {
                TransactItems =
                [
                    new TransactWriteItem
                    {
                        Put = new Put
                        {
                            TableName = usersTable,
                            Item = new Dictionary<string, AttributeValue>
                            {
                                ["userId"] = new AttributeValue { S = sentinelKey },
                                ["ownerId"] = new AttributeValue { S = identity.UserId }
                            },
                            ConditionExpression = "attribute_not_exists(userId)"
                        }
                    },
                    new TransactWriteItem
                    {
                        Put = new Put
                        {
                            TableName = usersTable,
                            Item = UserToAttributeMap(identity),
                            ConditionExpression = "attribute_not_exists(userId)"
                        }
                    }
                ]
            });

            return identity;
        }
        catch (TransactionCanceledException)
        {
            throw new InvalidOperationException($"An identity with email '{normalizedEmail}' already exists.");
        }
    }

    private static Dictionary<string, AttributeValue> UserToAttributeMap(AuthStackIdentity u) => new()
    {
        ["userId"] = new AttributeValue { S = u.UserId },
        // Lowercase mirrors the sentinel hash normalization so GSI lookups are case-insensitive.
        ["email"] = new AttributeValue { S = u.Email.ToLowerInvariant() },
        ["displayName"] = new AttributeValue { S = u.DisplayName },
        ["providers"] = new AttributeValue
        {
            L = u.Providers.Select(p => new AttributeValue { S = p }).ToList(),
            IsLSet = true
        },
        ["createdAt"] = new AttributeValue { S = u.CreatedAt },
        ["lastLoginAt"] = new AttributeValue { S = u.LastLoginAt }
    };

    private static AuthStackIdentity ToModel(IdentityEntity e) => new()
    {
        UserId = e.UserId,
        Email = e.Email,
        DisplayName = e.DisplayName,
        Providers = e.Providers,
        CreatedAt = e.CreatedAt,
        LastLoginAt = e.LastLoginAt
    };

    private static IdentityEntity ToEntity(AuthStackIdentity u) => new()
    {
        UserId = u.UserId,
        Email = u.Email.ToLowerInvariant(),
        DisplayName = u.DisplayName,
        Providers = u.Providers,
        CreatedAt = u.CreatedAt,
        LastLoginAt = u.LastLoginAt
    };
}
