using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.Dynamo;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using AuthStackId.AuthStack.Storage.InMemory;
using AuthStackId.AuthStack.Storage.Redis.Stores;
using AuthStackId.AuthStack.Tests.Storage.EfCore;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>The behaviour every <see cref="IAuthStackSamlProviderStore"/> shares, run against each backend,
/// the real servers among them: a provider kept whole, one id once, and a change kept only on the version it
/// was made on.</summary>
public class SamlProviderStoreContractTests
{
    public static TheoryData<StoreKind> Backends => new()
    {
        StoreKind.InMemory,
        StoreKind.EfCoreSqlite,
        StoreKind.EfCorePostgreSql,
        StoreKind.EfCoreSqlServer,
        StoreKind.Redis,
        StoreKind.DynamoDb,
    };

    private static StoredSamlProvider Provider(string id = "acme") => new()
    {
        Id = id,
        Name = "Acme Corp",
        MetadataUrl = "https://idp.example.test/metadata",
        EmailDomains = ["acme.com", "acme.co.uk"],
        NameIdFormat = "persistent",
        SignRequests = true,
        ForceAuthn = true,
        MetadataRefreshIntervalHours = 6,
        HttpTimeoutSeconds = 20,
        CreatedBy = "admin@example.com",
        CreatedAt = "2026-12-02T10:00:00.0000000+00:00",
        UpdatedBy = "admin@example.com",
        UpdatedAt = "2026-12-02T10:00:00.0000000+00:00",
    };

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_provider_is_read_back_whole_at_version_one(StoreKind kind)
    {
        await using var backend = await ProviderBackend.CreateAsync(kind);

        var created = await backend.Store.CreateAsync(Provider());

        Assert.Equal(1, created!.Version);
        var read = await backend.Store.GetAsync("acme");
        Assert.NotNull(read);
        Assert.Equal(1, read.Version);
        Assert.Equal("Acme Corp", read.Name);
        Assert.True(read.Enabled);
        Assert.Equal("https://idp.example.test/metadata", read.MetadataUrl);
        Assert.Equal(["acme.com", "acme.co.uk"], read.EmailDomains);
        Assert.Equal("persistent", read.NameIdFormat);
        Assert.True(read.SignRequests);
        Assert.True(read.ForceAuthn);
        Assert.Equal(6, read.MetadataRefreshIntervalHours);
        Assert.Equal(20, read.HttpTimeoutSeconds);
        Assert.Equal("admin@example.com", read.CreatedBy);
        Assert.Equal(Provider().CreatedAt, read.CreatedAt);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task An_unknown_id_holds_nothing(StoreKind kind)
    {
        await using var backend = await ProviderBackend.CreateAsync(kind);

        Assert.Null(await backend.Store.GetAsync("nobody"));
        Assert.Empty(await backend.Store.ListAsync());
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task An_id_is_taken_once(StoreKind kind)
    {
        await using var backend = await ProviderBackend.CreateAsync(kind);
        await backend.Store.CreateAsync(Provider());

        Assert.Null(await backend.Store.CreateAsync(Provider() with { Name = "Another" }));
        Assert.Equal("Acme Corp", (await backend.Store.GetAsync("acme"))!.Name);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task The_list_has_every_provider_off_ones_included(StoreKind kind)
    {
        await using var backend = await ProviderBackend.CreateAsync(kind);
        await backend.Store.CreateAsync(Provider("acme"));
        var globex = await backend.Store.CreateAsync(Provider("globex"));
        await backend.Store.UpdateAsync(globex! with { Enabled = false });

        var listed = await backend.Store.ListAsync();

        Assert.Equal(["acme", "globex"], listed.Select(p => p.Id).Order(StringComparer.Ordinal));
        Assert.False(listed.Single(p => p.Id == "globex").Enabled);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_change_on_the_stored_version_is_kept_at_the_next(StoreKind kind)
    {
        await using var backend = await ProviderBackend.CreateAsync(kind);
        var created = await backend.Store.CreateAsync(Provider());

        var updated = await backend.Store.UpdateAsync(created! with { Name = "Acme Inc", EmailDomains = ["acme.com"] });

        Assert.Equal(2, updated!.Version);
        var read = await backend.Store.GetAsync("acme");
        Assert.Equal(2, read!.Version);
        Assert.Equal("Acme Inc", read.Name);
        Assert.Equal(["acme.com"], read.EmailDomains);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_change_on_an_older_version_is_refused(StoreKind kind)
    {
        await using var backend = await ProviderBackend.CreateAsync(kind);
        var created = await backend.Store.CreateAsync(Provider());
        await backend.Store.UpdateAsync(created! with { Name = "First" });

        Assert.Null(await backend.Store.UpdateAsync(created with { Name = "Second" }));

        Assert.Equal("First", (await backend.Store.GetAsync("acme"))!.Name);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_change_to_a_provider_that_is_gone_is_refused(StoreKind kind)
    {
        await using var backend = await ProviderBackend.CreateAsync(kind);

        Assert.Null(await backend.Store.UpdateAsync(Provider() with { Version = 1 }));
        Assert.Null(await backend.Store.GetAsync("acme"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Of_changes_made_at_the_same_moment_on_one_version_one_is_kept(StoreKind kind)
    {
        await using var backend = await ProviderBackend.CreateAsync(kind);
        var created = await backend.Store.CreateAsync(Provider());

        var results = await Task.WhenAll(Enumerable.Range(0, 10)
            .Select(i => backend.Store.UpdateAsync(created! with { Name = $"Name {i}" })));

        var kept = Assert.Single(results, r => r is not null);
        Assert.Equal(kept!.Name, (await backend.Store.GetAsync("acme"))!.Name);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_deleted_provider_is_gone_and_its_id_free(StoreKind kind)
    {
        await using var backend = await ProviderBackend.CreateAsync(kind);
        await backend.Store.CreateAsync(Provider());

        Assert.True(await backend.Store.DeleteAsync("acme"));
        Assert.False(await backend.Store.DeleteAsync("acme"));

        Assert.Null(await backend.Store.GetAsync("acme"));
        Assert.Empty(await backend.Store.ListAsync());
        Assert.Equal(1, (await backend.Store.CreateAsync(Provider()))!.Version);
    }

    /// <summary>One backend's provider store, ready to use, and what disposing it removes.</summary>
    private sealed class ProviderBackend(IAuthStackSamlProviderStore store, Func<ValueTask> dispose) : IAsyncDisposable
    {
        public IAuthStackSamlProviderStore Store { get; } = store;

        public ValueTask DisposeAsync() => dispose();

        public static async Task<ProviderBackend> CreateAsync(StoreKind kind)
        {
            switch (kind)
            {
                case StoreKind.InMemory:
                    return new ProviderBackend(new InMemorySamlProviderStore(), () => ValueTask.CompletedTask);
                case StoreKind.EfCoreSqlite or StoreKind.EfCorePostgreSql or StoreKind.EfCoreSqlServer:
                    var db = EfCoreTestDb.CreateForConcurrency(kind switch
                    {
                        StoreKind.EfCoreSqlite => EfCoreDatabase.Sqlite,
                        StoreKind.EfCorePostgreSql => EfCoreDatabase.PostgreSql,
                        _ => EfCoreDatabase.SqlServer,
                    });
                    return new ProviderBackend(new EfCoreSamlProviderStore(db.Factory), () =>
                    {
                        db.Dispose();
                        return ValueTask.CompletedTask;
                    });
                case StoreKind.Redis:
                    var redis = await RedisTestServer.ConnectAsync();
                    return new ProviderBackend(new RedisSamlProviderStore(redis.Mux, redis.Options()), redis.DisposeAsync);
                case StoreKind.DynamoDb:
                    var dynamo = await DynamoTestServer.CreateAsync(DynamoTestTable.SamlProviders);
                    return new ProviderBackend(new DynamoSamlProviderStore(dynamo.Db), dynamo.DisposeAsync);
                default:
                    throw new ArgumentOutOfRangeException(nameof(kind), kind, "Not a store backend.");
            }
        }
    }
}
