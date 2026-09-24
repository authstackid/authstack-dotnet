using System.Security.Cryptography;
using System.Text;
using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.Dynamo.Entities;

namespace AuthStackId.AuthStack.Storage.Dynamo;

internal class DynamoUserStore(DynamoAuthDb db) : IAuthStackUserStore
{
    public async Task<AuthStackUser?> GetAsync(string userId)
    {
        var entity = await db.GetAsync<UserEntity>(userId);
        return entity is null ? null : ToModel(entity);
    }

    public async Task<AuthStackUser?> GetByEmailAsync(string email)
    {
        // Normalize before querying so the GSI lookup matches the lowercase value stored at write time.
        var results = await db.QueryIndexAsync<UserEntity>("email-index", "email", email.ToLowerInvariant());
        var entity = results.FirstOrDefault();
        return entity is null ? null : ToModel(entity);
    }

    public Task SaveAsync(AuthStackUser user) =>
        db.SaveAsync(ToEntity(user));

    public async Task<AuthStackUser> CreateAsync(AuthStackUser user)
    {
        var normalizedEmail = user.Email.ToLowerInvariant();

        // SHA-256 hash of the email guards the sentinel partition key against PII exposure
        // in CloudTrail logs and DynamoDB Streams. See the sentinel comment block below.
        var emailHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalizedEmail))).ToLowerInvariant();

        // "uhash#" sentinel reserves the email atomically within the users table.
        // TransactWriteItems with attribute_not_exists ensures only one concurrent registration wins.
        var sentinelKey = "uhash#" + emailHash;
        var usersTable = db.TablePrefix + "authstack-users";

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
                                ["ownerId"] = new AttributeValue { S = user.UserId }
                            },
                            ConditionExpression = "attribute_not_exists(userId)"
                        }
                    },
                    new TransactWriteItem
                    {
                        Put = new Put
                        {
                            TableName = usersTable,
                            Item = UserToAttributeMap(user),
                            ConditionExpression = "attribute_not_exists(userId)"
                        }
                    }
                ]
            });

            return user;
        }
        catch (TransactionCanceledException)
        {
            throw new InvalidOperationException($"A user with email '{normalizedEmail}' already exists.");
        }
    }

    private static Dictionary<string, AttributeValue> UserToAttributeMap(AuthStackUser u)
    {
        var item = new Dictionary<string, AttributeValue>
        {
            ["userId"] = new AttributeValue { S = u.UserId },
            // Lowercase mirrors the sentinel hash normalization so GSI lookups are case-insensitive.
            ["email"] = new AttributeValue { S = u.Email.ToLowerInvariant() },
            ["name"] = new AttributeValue { S = u.Name },
            ["createdAt"] = new AttributeValue { S = u.CreatedAt },
            ["lastLoginAt"] = new AttributeValue { S = u.LastLoginAt }
        };

        // Omitted rather than written empty: DynamoDB rejects a null S, and an absent attribute is
        // already how "no provider identity recorded" reads back.
        var identities = ProviderIdentitiesText.ToText(u.Identities);
        if (identities is not null)
            item["identities"] = new AttributeValue { S = identities };

        return item;
    }

    private static AuthStackUser ToModel(UserEntity e) => new()
    {
        UserId = e.UserId,
        Email = e.Email,
        Name = e.Name,
        CreatedAt = e.CreatedAt,
        LastLoginAt = e.LastLoginAt,
        Identities = ProviderIdentitiesText.FromText(e.Identities)
    };

    private static UserEntity ToEntity(AuthStackUser u) => new()
    {
        UserId = u.UserId,
        Email = u.Email.ToLowerInvariant(),
        Name = u.Name,
        CreatedAt = u.CreatedAt,
        LastLoginAt = u.LastLoginAt,
        Identities = ProviderIdentitiesText.ToText(u.Identities)
    };
}
