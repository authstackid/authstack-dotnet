using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary><c>ConsumeAsync</c> on each backend of the state store: one atomic step that gives the
/// state to exactly one caller. Redis and DynamoDB Local are the real servers, since a mock cannot say
/// whether a command is atomic.</summary>
public class StateStoreConsumeTests
{
    public static TheoryData<StoreKind> Backends => new()
    {
        StoreKind.InMemory,
        StoreKind.EfCore,
        StoreKind.Redis,
        StoreKind.DynamoDb,
    };

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Consume_returns_the_state_and_removes_it(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.CreateAsync("nonce-1", codeVerifier: "verifier-1");

        var state = await backend.States.ConsumeAsync("nonce-1");

        Assert.NotNull(state);
        Assert.Equal("nonce-1", state.StateToken);
        Assert.Equal("verifier-1", state.CodeVerifier);
        Assert.Null(await backend.States.GetAsync("nonce-1"));
        Assert.Null(await backend.States.ConsumeAsync("nonce-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Consume_returns_a_completed_sign_in_whole(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.CreateAsync("nonce-1");
        await backend.States.CompleteAsync("nonce-1", "user-1", "session-1", "/welcome");

        var state = await backend.States.ConsumeAsync("nonce-1");

        Assert.NotNull(state);
        Assert.Equal("user-1", state.UserId);
        Assert.Equal("session-1", state.SessionId);
        Assert.Equal("/welcome", state.RedirectUrl);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Consume_of_an_unknown_state_gives_null(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);

        Assert.Null(await backend.States.ConsumeAsync("never-made"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Consume_refuses_a_state_past_its_expiry(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.CreateAsync("nonce-1");
        await backend.States.CompleteAsync("nonce-1", "user-1", "session-1");
        await backend.ExpireStateAsync("nonce-1");

        Assert.Null(await backend.States.ConsumeAsync("nonce-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Consume_leaves_other_states_alone(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.CreateAsync("nonce-1");
        await backend.States.CreateAsync("nonce-2");

        await backend.States.ConsumeAsync("nonce-1");

        Assert.NotNull(await backend.States.GetAsync("nonce-2"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Concurrent_consumers_of_one_state_give_it_to_exactly_one(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.CreateAsync("nonce-1");
        await backend.States.CompleteAsync("nonce-1", "user-1", "session-1");

        // Started together, not on threads of their own: SQLite's one shared connection locks under
        // real parallelism, which says nothing about the store. Redis and DynamoDB overlap anyway, on
        // the server.
        var results = await Task.WhenAll(
            Enumerable.Range(0, 8).Select(_ => backend.States.ConsumeAsync("nonce-1")));

        Assert.Single(results, state => state is not null);
        Assert.Null(await backend.States.GetAsync("nonce-1"));
    }
}
