using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Storage.Dynamo;
using AuthStackId.AuthStack.Storage.EfCore.Stores;
using AuthStackId.AuthStack.Storage.InMemory;
using AuthStackId.AuthStack.Storage.Redis.Stores;
using AuthStackId.AuthStack.Tests.Storage.EfCore;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>The behaviour every <see cref="IAuthStackSamlAttemptStore"/> shares, run against each backend,
/// the real servers among them: a ring per provider that a flood can't grow, and an answer put on its
/// attempt once.</summary>
public class SamlAttemptStoreContractTests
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

    private static readonly SamlFacts Facts = new()
    {
        Issuer = "https://idp.example.test/saml",
        Audiences = ["https://other.example.test"],
        Signed = "assertion",
        SigningCertificate = new SamlCertificateFact("AB12", "2026-01-01T00:00:00.0000000+00:00", "2027-01-01T00:00:00.0000000+00:00"),
        AttributeNames = ["mail", "displayName"],
        EmailDomain = "acme.com",
    };

    private static SamlAttempt Start(string id, string provider = "acme") =>
        new(id, provider, "https://app.example.test/authstack/saml/acme/callback", "2026-12-02T10:00:00.0000000+00:00", null);

    private static SamlAnswer Answer(string outcome = "signed_in") =>
        new("2026-12-02T10:00:20.0000000+00:00", outcome, null, Facts);

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Slots_go_round_the_ring_from_the_first(StoreKind kind)
    {
        await using var backend = await AttemptBackend.CreateAsync(kind);

        var slots = new List<int>();
        for (var i = 0; i < SamlAttemptRing.Size + 2; i++)
            slots.Add(await backend.Store.NextSlotAsync("acme"));

        Assert.Equal([.. Enumerable.Range(0, SamlAttemptRing.Size), 0, 1], slots);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Each_provider_has_a_counter_of_its_own(StoreKind kind)
    {
        await using var backend = await AttemptBackend.CreateAsync(kind);

        await backend.Store.NextSlotAsync("acme");
        await backend.Store.NextSlotAsync("acme");

        Assert.Equal(0, await backend.Store.NextSlotAsync("globex"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Slots_taken_at_the_same_moment_are_all_different(StoreKind kind)
    {
        await using var backend = await AttemptBackend.CreateAsync(kind);

        var slots = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => backend.Store.NextSlotAsync("acme")));

        Assert.Equal(20, slots.Distinct().Count());
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task An_attempt_is_read_back_whole(StoreKind kind)
    {
        await using var backend = await AttemptBackend.CreateAsync(kind);
        var attempt = Start("_007abc") with { Answer = Answer("provider_setup_error") with { Reason = "audience" } };

        await backend.Store.WriteAsync(7, attempt);

        var read = await backend.Store.GetAsync("acme", 7);
        Assert.NotNull(read);
        Assert.Equal(attempt.Id, read.Id);
        Assert.Equal(attempt.CallbackUrl, read.CallbackUrl);
        Assert.Equal(attempt.StartedAt, read.StartedAt);
        Assert.Equal("audience", read.Answer!.Reason);
        Assert.Equal(Facts.Audiences, read.Answer.Facts.Audiences);
        Assert.Equal(Facts.SigningCertificate, read.Answer.Facts.SigningCertificate);
        Assert.Equal(Facts.AttributeNames, read.Answer.Facts.AttributeNames);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task An_empty_slot_and_an_unknown_provider_hold_nothing(StoreKind kind)
    {
        await using var backend = await AttemptBackend.CreateAsync(kind);
        await backend.Store.WriteAsync(0, Start("_000abc"));

        Assert.Null(await backend.Store.GetAsync("acme", 1));
        Assert.Empty(await backend.Store.ListAsync("globex"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_write_replaces_what_the_slot_held(StoreKind kind)
    {
        await using var backend = await AttemptBackend.CreateAsync(kind);
        await backend.Store.WriteAsync(3, Start("_003old") with { Answer = Answer() });

        await backend.Store.WriteAsync(3, Start("_003new"));

        var read = await backend.Store.GetAsync("acme", 3);
        Assert.Equal("_003new", read!.Id);
        Assert.Null(read.Answer);
        // The slot's new attempt takes an answer, though the old one had one.
        Assert.True(await backend.Store.AnswerAsync("acme", 3, "_003new", Answer()));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task An_answer_goes_on_its_start(StoreKind kind)
    {
        await using var backend = await AttemptBackend.CreateAsync(kind);
        await backend.Store.WriteAsync(5, Start("_005abc"));

        Assert.True(await backend.Store.AnswerAsync("acme", 5, "_005abc", Answer()));

        var read = await backend.Store.GetAsync("acme", 5);
        Assert.Equal("signed_in", read!.Answer!.Outcome);
        Assert.Equal(Start("_005abc").StartedAt, read.StartedAt);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task An_answer_is_not_put_on_another_attempt(StoreKind kind)
    {
        await using var backend = await AttemptBackend.CreateAsync(kind);
        await backend.Store.WriteAsync(5, Start("_005new"));

        Assert.False(await backend.Store.AnswerAsync("acme", 5, "_005old", Answer()));
        Assert.False(await backend.Store.AnswerAsync("acme", 6, "_006abc", Answer()));

        Assert.Null((await backend.Store.GetAsync("acme", 5))!.Answer);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Of_two_answers_to_one_attempt_the_first_is_kept(StoreKind kind)
    {
        await using var backend = await AttemptBackend.CreateAsync(kind);
        await backend.Store.WriteAsync(5, Start("_005abc"));

        Assert.True(await backend.Store.AnswerAsync("acme", 5, "_005abc", Answer("signed_in")));
        Assert.False(await backend.Store.AnswerAsync("acme", 5, "_005abc", Answer("state_replayed")));

        Assert.Equal("signed_in", (await backend.Store.GetAsync("acme", 5))!.Answer!.Outcome);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Answers_at_the_same_moment_put_one_on_the_attempt(StoreKind kind)
    {
        await using var backend = await AttemptBackend.CreateAsync(kind);
        await backend.Store.WriteAsync(5, Start("_005abc"));

        var results = await Task.WhenAll(Enumerable.Range(0, 10)
            .Select(i => backend.Store.AnswerAsync("acme", 5, "_005abc", Answer($"outcome-{i}"))));

        Assert.Single(results, won => won);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_deleted_ring_is_empty_and_starts_again_from_the_first_slot(StoreKind kind)
    {
        await using var backend = await AttemptBackend.CreateAsync(kind);
        await backend.Store.NextSlotAsync("acme");
        await backend.Store.NextSlotAsync("acme");
        await backend.Store.WriteAsync(0, Start("_000abc"));
        await backend.Store.WriteAsync(1, Start("_001abc"));
        await backend.Store.WriteAsync(0, Start("_000xyz", provider: "globex"));

        await backend.Store.DeleteAsync("acme");

        Assert.Empty(await backend.Store.ListAsync("acme"));
        Assert.Equal(0, await backend.Store.NextSlotAsync("acme"));
        // Another provider's ring stays.
        Assert.Single(await backend.Store.ListAsync("globex"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_flood_of_login_requests_leaves_the_ring_at_its_size(StoreKind kind)
    {
        await using var backend = await AttemptBackend.CreateAsync(kind);
        using var idp = SamlTestIdp.Create();
        await using var web = await TestWebApp.CreateAsync(
            admin: o => o.AllowAccess(_ => ValueTask.FromResult(true)),
            extraConfig: idp.Settings(),
            services: s => s.AddSingleton(backend.Store));

        var ids = new List<string>();
        for (var i = 0; i < SamlAttemptRing.Size + 30; i++)
        {
            var response = await web.CreateBareClient().GetAsync("/authstack/saml/acme/login");
            ids.Add(SamlTestIdp.ReadRequest(response.Headers.Location!).Id);
        }

        var kept = (await backend.Store.ListAsync("acme")).Select(a => a.Id).ToHashSet();
        Assert.Equal(SamlAttemptRing.Size, kept.Count);
        Assert.Equal(ids.Skip(30).ToHashSet(), kept);
    }

    /// <summary>One backend's attempt store, ready to use, and what disposing it removes.</summary>
    private sealed class AttemptBackend(IAuthStackSamlAttemptStore store, Func<ValueTask> dispose) : IAsyncDisposable
    {
        public IAuthStackSamlAttemptStore Store { get; } = store;

        public ValueTask DisposeAsync() => dispose();

        public static async Task<AttemptBackend> CreateAsync(StoreKind kind)
        {
            switch (kind)
            {
                case StoreKind.InMemory:
                    return new AttemptBackend(new InMemorySamlAttemptStore(), () => ValueTask.CompletedTask);
                case StoreKind.EfCoreSqlite or StoreKind.EfCorePostgreSql or StoreKind.EfCoreSqlServer:
                    var db = EfCoreTestDb.CreateForConcurrency(kind switch
                    {
                        StoreKind.EfCoreSqlite => EfCoreDatabase.Sqlite,
                        StoreKind.EfCorePostgreSql => EfCoreDatabase.PostgreSql,
                        _ => EfCoreDatabase.SqlServer,
                    });
                    return new AttemptBackend(new EfCoreSamlAttemptStore(db.Factory), () =>
                    {
                        db.Dispose();
                        return ValueTask.CompletedTask;
                    });
                case StoreKind.Redis:
                    var redis = await RedisTestServer.ConnectAsync();
                    return new AttemptBackend(new RedisSamlAttemptStore(redis.Mux, redis.Options()), redis.DisposeAsync);
                case StoreKind.DynamoDb:
                    var dynamo = await DynamoTestServer.CreateAsync(DynamoTestTable.SamlAttempts);
                    return new AttemptBackend(new DynamoSamlAttemptStore(dynamo.Db), dynamo.DisposeAsync);
                default:
                    throw new ArgumentOutOfRangeException(nameof(kind), kind, "Not a store backend.");
            }
        }
    }
}
