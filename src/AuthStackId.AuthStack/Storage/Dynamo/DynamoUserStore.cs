using System.Security.Cryptography;
using System.Text;
using Amazon.DynamoDBv2.Model;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Storage.Dynamo.Entities;

namespace AuthStackId.AuthStack.Storage.Dynamo;

internal class DynamoUserStore(DynamoAuthDb db) : IAuthStackUserStore, IAuthStackUserQuery, IAuthStackUserReindex
{
    public async Task<AuthStackUser?> GetAsync(string userId)
    {
        var entity = await db.GetAsync<UserEntity>(userId);
        return entity is null ? null : ToModel(entity);
    }

    public async Task<AuthStackUser?> GetByEmailAsync(string email)
    {
        // Normalize before querying so the GSI lookup matches the lowercase value stored at write time.
        var normalizedEmail = email.ToLowerInvariant();
        var results = await db.QueryIndexAsync<UserEntity>("email-index", "email", normalizedEmail);
        var entity = results.FirstOrDefault();
        if (entity is not null)
            return ToModel(entity);

        // A global secondary index is always eventually consistent and takes no consistent read, so
        // it may not list a user created an instant ago. CreateAsync saw that user as the "already
        // exists" of two sign-ins racing for one address, and then asks for it by email. The sentinel
        // that CreateAsync wrote with the user is an item of the table and can be read consistently.
        var sentinel = await db.RawClient.GetItemAsync(new GetItemRequest
        {
            TableName = UsersTable,
            Key = new Dictionary<string, AttributeValue> { ["userId"] = new() { S = SentinelKey(normalizedEmail) } },
            ConsistentRead = true
        });
        return sentinel.Item is { Count: > 0 } && sentinel.Item.TryGetValue("ownerId", out var owner)
            ? await GetAsync(owner.S)
            : null;
    }

    public Task SaveAsync(AuthStackUser user) =>
        db.SaveAsync(ToEntity(user));

    public async Task RecordSignInAsync(AuthStackUser user)
    {
        var values = new Dictionary<string, AttributeValue> { [":lastLoginAt"] = new() { S = user.LastLoginAt } };
        var update = "SET lastLoginAt = :lastLoginAt";

        // An absent attribute is how "no provider identity recorded" reads back (see UserToAttributeMap).
        var identities = ProviderIdentitiesText.ToText(user.Identities);
        if (identities is null)
        {
            update += " REMOVE identities";
        }
        else
        {
            update += ", identities = :identities";
            values[":identities"] = new() { S = identities };
        }

        try
        {
            await db.RawClient.UpdateItemAsync(new UpdateItemRequest
            {
                TableName = UsersTable,
                Key = new Dictionary<string, AttributeValue> { ["userId"] = new() { S = user.UserId } },
                UpdateExpression = update,
                ExpressionAttributeValues = values,
                // Without the condition an update would create a row for an id that is not stored.
                ConditionExpression = "attribute_exists(userId)"
            });
        }
        catch (ConditionalCheckFailedException)
        {
            // No such user: nothing to record.
        }
    }

    public async Task<AuthStackUser> CreateAsync(AuthStackUser user)
    {
        var normalizedEmail = user.Email.ToLowerInvariant();

        // "uhash#" sentinel reserves the email atomically within the users table.
        // TransactWriteItems with attribute_not_exists ensures only one concurrent registration wins.
        var sentinelKey = SentinelKey(normalizedEmail);
        var usersTable = UsersTable;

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

    private string UsersTable => db.TablePrefix + "authstack-users";

    /// <summary>The key of the item that reserves an email address. The SHA-256 hash of the address
    /// guards the partition key against PII exposure in CloudTrail logs and DynamoDB Streams.</summary>
    private static string SentinelKey(string normalizedEmail) =>
        "uhash#" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalizedEmail))).ToLowerInvariant();

    private static Dictionary<string, AttributeValue> UserToAttributeMap(AuthStackUser u)
    {
        var item = new Dictionary<string, AttributeValue>
        {
            ["userId"] = new AttributeValue { S = u.UserId },
            // Lowercase mirrors the sentinel hash normalization so GSI lookups are case-insensitive.
            ["email"] = new AttributeValue { S = u.Email.ToLowerInvariant() },
            ["name"] = new AttributeValue { S = u.Name },
            ["createdAt"] = new AttributeValue { S = u.CreatedAt },
            ["lastLoginAt"] = new AttributeValue { S = u.LastLoginAt },
            // Hash key of created-index — every save writes it, so anyone who signs in is indexed.
            ["kind"] = new AttributeValue { S = "user" }
        };

        // Omitted rather than written empty: DynamoDB rejects a null S, and an absent attribute is
        // already how "no provider identity recorded" / "not locked" reads back.
        var identities = ProviderIdentitiesText.ToText(u.Identities);
        if (identities is not null)
            item["identities"] = new AttributeValue { S = identities };

        if (u.LockedAt is not null)
            item["lockedAt"] = new AttributeValue { S = u.LockedAt };
        if (u.LockedBy is not null)
            item["lockedBy"] = new AttributeValue { S = u.LockedBy };
        if (u.LockReason is not null)
            item["lockReason"] = new AttributeValue { S = u.LockReason };

        return item;
    }

    public async Task<UserPage> ListNewestFirstAsync(string? cursor, int pageSize = 25)
    {
        var (items, nextCursor) = await db.QueryPageDescendingAsync<UserEntity>(
            "created-index", "kind", "user", pageSize, cursor);
        return new UserPage(items.Select(ToModel).ToList(), nextCursor);
    }

    public Task<AuthStackUser?> FindByEmailAsync(string email) => GetByEmailAsync(email);

    public Task<AuthStackUser?> FindByIdAsync(string userId) => GetAsync(userId);

    /// <summary>Scans the whole table — the created-index GSI itself cannot find these rows, since
    /// its hash key is the very attribute missing from them. Used once, from the admin dashboard's
    /// setup job, never on a request path.</summary>
    public async Task<int> ReindexMissingAsync(CancellationToken ct = default)
    {
        var usersTable = db.TablePrefix + "authstack-users";
        var fixedCount = 0;
        Dictionary<string, AttributeValue>? lastKey = null;

        do
        {
            var scan = await db.RawClient.ScanAsync(new ScanRequest
            {
                TableName = usersTable,
                FilterExpression = "attribute_not_exists(kind) AND attribute_not_exists(ownerId)",
                ExclusiveStartKey = lastKey,
            }, ct);

            foreach (var item in scan.Items)
            {
                await db.RawClient.UpdateItemAsync(new UpdateItemRequest
                {
                    TableName = usersTable,
                    Key = new Dictionary<string, AttributeValue> { ["userId"] = item["userId"] },
                    UpdateExpression = "SET #kind = :kind",
                    ConditionExpression = "attribute_not_exists(#kind)",
                    ExpressionAttributeNames = new Dictionary<string, string> { ["#kind"] = "kind" },
                    ExpressionAttributeValues = new Dictionary<string, AttributeValue> { [":kind"] = new() { S = "user" } },
                }, ct);
                fixedCount++;
            }

            lastKey = scan.LastEvaluatedKey?.Count > 0 ? scan.LastEvaluatedKey : null;
        } while (lastKey is not null);

        return fixedCount;
    }

    /// <summary>Stops at the first page that has a match, rather than paging the whole table the way
    /// <see cref="ReindexMissingAsync"/> must to fix every row.</summary>
    public async Task<bool> HasUnindexedUsersAsync(CancellationToken ct = default)
    {
        var usersTable = db.TablePrefix + "authstack-users";
        Dictionary<string, AttributeValue>? lastKey = null;

        do
        {
            var scan = await db.RawClient.ScanAsync(new ScanRequest
            {
                TableName = usersTable,
                FilterExpression = "attribute_not_exists(kind) AND attribute_not_exists(ownerId)",
                ExclusiveStartKey = lastKey,
            }, ct);

            if (scan.Items.Count > 0)
                return true;

            lastKey = scan.LastEvaluatedKey?.Count > 0 ? scan.LastEvaluatedKey : null;
        } while (lastKey is not null);

        return false;
    }

    private static AuthStackUser ToModel(UserEntity e) => new()
    {
        UserId = e.UserId,
        Email = e.Email,
        Name = e.Name,
        CreatedAt = e.CreatedAt,
        LastLoginAt = e.LastLoginAt,
        LockedAt = e.LockedAt,
        LockedBy = e.LockedBy,
        LockReason = e.LockReason,
        Identities = ProviderIdentitiesText.FromText(e.Identities)
    };

    private static UserEntity ToEntity(AuthStackUser u) => new()
    {
        UserId = u.UserId,
        Email = u.Email.ToLowerInvariant(),
        Name = u.Name,
        CreatedAt = u.CreatedAt,
        LastLoginAt = u.LastLoginAt,
        LockedAt = u.LockedAt,
        LockedBy = u.LockedBy,
        LockReason = u.LockReason,
        Identities = ProviderIdentitiesText.ToText(u.Identities)
    };
}
