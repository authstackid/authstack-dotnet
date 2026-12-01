using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Storage;

/// <summary>The behaviour every <see cref="IAuthStackStateStore"/> shares, run against each backend. Redis
/// and DynamoDB Local are the real servers, since a mock cannot say whether a command is atomic, and
/// DynamoDB Local never deletes an item past its TTL, so a store that relied on that would show it.</summary>
public class StateStoreContractTests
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

    private static readonly PendingRegistration Grace = new(
        "test", new AuthStackUserInfo("grace@example.com", "Grace H", EmailVerification.VerifiedClaim, "subject-grace"));

    // ── Code verifiers ────────────────────────────────────────────────────────

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_code_verifier_is_taken_once(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveCodeVerifierAsync("state-1", "verifier-1");

        Assert.Equal("verifier-1", await backend.States.TakeCodeVerifierAsync("state-1"));
        Assert.Null(await backend.States.TakeCodeVerifierAsync("state-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task An_unknown_code_verifier_is_null(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);

        Assert.Null(await backend.States.TakeCodeVerifierAsync("never-made"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_code_verifier_past_its_expiry_is_not_handed_out(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveCodeVerifierAsync("state-1", "verifier-1");
        await backend.ExpireStateAsync(StateKeys.CodeVerifier + "state-1");

        Assert.Null(await backend.States.TakeCodeVerifierAsync("state-1"));
    }

    // ── Completed sign-ins ────────────────────────────────────────────────────

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_completed_sign_in_is_taken_whole_and_once(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveSignInAsync("nonce-1", new CompletedSignIn("user-1", "session-1", "/welcome"));

        Assert.Equal(new CompletedSignIn("user-1", "session-1", "/welcome"), await backend.States.TakeSignInAsync("nonce-1"));
        Assert.Null(await backend.States.TakeSignInAsync("nonce-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_completed_sign_in_without_a_destination_keeps_none(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveSignInAsync("nonce-1", new CompletedSignIn("user-1", "session-1", null));

        Assert.Null((await backend.States.TakeSignInAsync("nonce-1"))!.RedirectUrl);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task An_unknown_sign_in_is_null(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);

        Assert.Null(await backend.States.TakeSignInAsync("never-made"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_sign_in_past_its_expiry_is_not_handed_out(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveSignInAsync("nonce-1", new CompletedSignIn("user-1", "session-1", null));
        await backend.ExpireStateAsync(StateKeys.SignIn + "nonce-1");

        Assert.Null(await backend.States.TakeSignInAsync("nonce-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Taking_one_sign_in_leaves_the_others(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveSignInAsync("nonce-1", new CompletedSignIn("user-1", "session-1", null));
        await backend.States.SaveSignInAsync("nonce-2", new CompletedSignIn("user-2", "session-2", null));

        await backend.States.TakeSignInAsync("nonce-1");

        Assert.Equal("user-2", (await backend.States.TakeSignInAsync("nonce-2"))?.UserId);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Concurrent_takers_of_one_sign_in_give_it_to_exactly_one(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveSignInAsync("nonce-1", new CompletedSignIn("user-1", "session-1", null));

        // Started together, not on threads of their own: SQLite's one shared connection locks under
        // real parallelism, which says nothing about the store. Redis and DynamoDB overlap anyway, on
        // the server.
        var results = await Task.WhenAll(
            Enumerable.Range(0, 8).Select(_ => backend.States.TakeSignInAsync("nonce-1")));

        Assert.Single(results, signIn => signIn is not null);
    }

    // ── Extensions' completed sign-ins ────────────────────────────────────────

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task An_extension_sign_in_is_taken_whole_and_once(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveExtensionSignInAsync("ext-key-1", new CompletedSignIn("user-1", "session-1", "/welcome"));

        Assert.Equal(new CompletedSignIn("user-1", "session-1", "/welcome"), await backend.States.TakeExtensionSignInAsync("ext-key-1"));
        Assert.Null(await backend.States.TakeExtensionSignInAsync("ext-key-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task An_extension_sign_in_past_its_expiry_is_not_handed_out(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveExtensionSignInAsync("ext-key-1", new CompletedSignIn("user-1", "session-1", null));
        await backend.ExpireStateAsync(StateKeys.ExtensionSignIn + "ext-key-1");

        Assert.Null(await backend.States.TakeExtensionSignInAsync("ext-key-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Concurrent_takers_of_one_extension_sign_in_give_it_to_exactly_one(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveExtensionSignInAsync("ext-key-1", new CompletedSignIn("user-1", "session-1", null));

        var results = await Task.WhenAll(
            Enumerable.Range(0, 8).Select(_ => backend.States.TakeExtensionSignInAsync("ext-key-1")));

        Assert.Single(results, signIn => signIn is not null);
    }

    // ── Pending registrations ─────────────────────────────────────────────────

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_pending_registration_is_read_whole_and_left_in_place(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveRegistrationAsync("reg-1", Grace);

        Assert.Equal(Grace, await backend.States.GetRegistrationAsync("reg-1"));
        Assert.Equal(Grace, await backend.States.GetRegistrationAsync("reg-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Marking_the_email_revealed_shows_on_the_next_read(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveRegistrationAsync("reg-1", Grace);

        await backend.States.MarkEmailRevealedAsync("reg-1");

        Assert.Equal(Grace with { IsEmailRevealed = true }, await backend.States.GetRegistrationAsync("reg-1"));
        Assert.True((await backend.States.TakeRegistrationAsync("reg-1"))!.IsEmailRevealed);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Marking_an_unknown_registration_does_nothing(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);

        await backend.States.MarkEmailRevealedAsync("never-made");

        Assert.Null(await backend.States.GetRegistrationAsync("never-made"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_pending_registration_is_taken_once(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveRegistrationAsync("reg-1", Grace);

        Assert.Equal(Grace, await backend.States.TakeRegistrationAsync("reg-1"));
        Assert.Null(await backend.States.TakeRegistrationAsync("reg-1"));
        Assert.Null(await backend.States.GetRegistrationAsync("reg-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_pending_registration_past_its_expiry_is_neither_read_nor_taken(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveRegistrationAsync("reg-1", Grace);
        await backend.ExpireStateAsync(StateKeys.Registration + "reg-1");

        Assert.Null(await backend.States.GetRegistrationAsync("reg-1"));
        Assert.Null(await backend.States.TakeRegistrationAsync("reg-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Concurrent_takers_of_one_registration_give_it_to_exactly_one(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveRegistrationAsync("reg-1", Grace);

        var results = await Task.WhenAll(
            Enumerable.Range(0, 8).Select(_ => backend.States.TakeRegistrationAsync("reg-1")));

        Assert.Single(results, registration => registration is not null);
    }

    // ── SAML requests ─────────────────────────────────────────────────────────

    private static readonly PendingSamlRequest AcmeRequest = new("acme", new string('a', 64));

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_saml_request_is_taken_whole_and_once(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveSamlRequestAsync("_request-1", AcmeRequest);

        Assert.Equal(AcmeRequest, await backend.States.TakeSamlRequestAsync("_request-1"));
        Assert.Null(await backend.States.TakeSamlRequestAsync("_request-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task An_unknown_saml_request_is_null(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);

        Assert.Null(await backend.States.TakeSamlRequestAsync("_never-sent"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_saml_request_past_its_expiry_is_not_handed_out(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveSamlRequestAsync("_request-1", AcmeRequest);
        await backend.ExpireStateAsync(StateKeys.SamlRequest + "_request-1");

        Assert.Null(await backend.States.TakeSamlRequestAsync("_request-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Concurrent_takers_of_one_saml_request_give_it_to_exactly_one(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveSamlRequestAsync("_request-1", AcmeRequest);

        var results = await Task.WhenAll(
            Enumerable.Range(0, 8).Select(_ => backend.States.TakeSamlRequestAsync("_request-1")));

        Assert.Single(results, request => request is not null);
    }

    // ── The kinds stay apart ──────────────────────────────────────────────────

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task One_key_saved_as_each_kind_is_five_states(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveCodeVerifierAsync("key-1", "verifier-1");
        await backend.States.SaveSamlRequestAsync("key-1", AcmeRequest);
        await backend.States.SaveSignInAsync("key-1", new CompletedSignIn("user-1", "session-1", null));
        await backend.States.SaveExtensionSignInAsync("key-1", new CompletedSignIn("user-2", "session-2", null));
        await backend.States.SaveRegistrationAsync("key-1", Grace);

        Assert.Equal("verifier-1", await backend.States.TakeCodeVerifierAsync("key-1"));
        Assert.Equal(AcmeRequest, await backend.States.TakeSamlRequestAsync("key-1"));
        Assert.Equal("user-1", (await backend.States.TakeSignInAsync("key-1"))?.UserId);
        Assert.Equal("user-2", (await backend.States.TakeExtensionSignInAsync("key-1"))?.UserId);
        Assert.Equal(Grace, await backend.States.TakeRegistrationAsync("key-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_saml_request_is_never_found_as_a_verifier_or_a_sign_in(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveSamlRequestAsync("key-1", AcmeRequest);

        Assert.Null(await backend.States.TakeCodeVerifierAsync("key-1"));
        Assert.Null(await backend.States.TakeSignInAsync("key-1"));
        Assert.Null(await backend.States.TakeRegistrationAsync("key-1"));
        Assert.Equal(AcmeRequest, await backend.States.TakeSamlRequestAsync("key-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task An_extension_sign_in_is_never_found_as_a_web_sign_in(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveExtensionSignInAsync("ext-key-1", new CompletedSignIn("user-1", "session-1", null));

        Assert.Null(await backend.States.TakeSignInAsync("ext-key-1"));
        Assert.NotNull(await backend.States.TakeExtensionSignInAsync("ext-key-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_registration_is_never_found_as_a_sign_in_or_a_verifier(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveRegistrationAsync("key-1", Grace);

        Assert.Null(await backend.States.TakeSignInAsync("key-1"));
        Assert.Null(await backend.States.TakeExtensionSignInAsync("key-1"));
        Assert.Null(await backend.States.TakeCodeVerifierAsync("key-1"));
        Assert.Equal(Grace, await backend.States.GetRegistrationAsync("key-1"));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_sign_in_is_never_found_as_a_registration_or_a_verifier(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);
        await backend.States.SaveSignInAsync("key-1", new CompletedSignIn("user-1", "session-1", null));

        Assert.Null(await backend.States.GetRegistrationAsync("key-1"));
        Assert.Null(await backend.States.TakeRegistrationAsync("key-1"));
        Assert.Null(await backend.States.TakeCodeVerifierAsync("key-1"));
        Assert.Null(await backend.States.TakeExtensionSignInAsync("key-1"));
        Assert.NotNull(await backend.States.TakeSignInAsync("key-1"));
    }

    // ── Spent state-token ids ─────────────────────────────────────────────────

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_state_token_id_is_spent_once(StoreKind kind)
    {
        await using var backend = await StoreBackend.CreateAsync(kind);

        Assert.True(await backend.States.TryMarkStateJtiConsumedAsync("jti-1"));
        Assert.False(await backend.States.TryMarkStateJtiConsumedAsync("jti-1"));
        Assert.True(await backend.States.TryMarkStateJtiConsumedAsync("jti-2"));
    }
}
