using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Storage;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>/refresh, /exchange and /logout under real timing, on each backend the session and state
/// stores come in: the stores sit behind a <see cref="StoreLatency"/>, so a second request can arrive
/// while the first one's write is still on its way. The races these cover are invisible to a store
/// that answers at once, which is why the in-memory concurrency tests never saw them.</summary>
public class RefreshExchangeConcurrencyTests
{
    // Reads are quick and writes are slow, as on a real store: what a race needs is a request that
    // reads while another's write has not landed yet.
    private static readonly StoreLatency Slow = new(Read: TimeSpan.FromMilliseconds(10), Write: TimeSpan.FromMilliseconds(300));

    // The address of the person a pending registration is for: not the harness's signed-in user.
    private const string NewcomerEmail = "grace@example.com";

    public static TheoryData<StoreKind> Backends => new()
    {
        StoreKind.InMemory,
        StoreKind.EfCoreSqlite,
        StoreKind.EfCorePostgreSql,
        StoreKind.EfCoreSqlServer,
        StoreKind.Redis,
        StoreKind.DynamoDb,
    };

    // ── /refresh ──────────────────────────────────────────────────────────────

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Crossed_refreshes_both_succeed_and_nothing_is_revoked(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, Slow);
        var session = await harness.SignInAsync();
        var otherDevice = await harness.SignInAsync();

        // The second tab's refresh arrives in the middle of the first one's: after its successor is
        // written and before its swap lands. Both then make a successor and race for the swap, and
        // the one that loses is forwarded to the winner's. Made after the swap, the winner's
        // successor would not exist yet for it to be forwarded to. The hold puts the second refresh
        // between the first one's two writes, in whichever order they come, on a busy machine too.
        // A first refresh that answers without writing still reaches the checks, which say why, once
        // the second refresh's held write has waited out the hold's limit.
        var hold = harness.HoldWrites(letThrough: 1);
        var first = harness.RefreshAsync(session);
        await Task.WhenAny(hold.LetThroughLanded, first);
        var second = harness.RefreshAsync(session);
        var responses = await Task.WhenAll(first, second);

        await AssertAllOkAsync(responses);
        Assert.NotNull(await harness.Backend.Sessions.GetAsync(otherDevice));

        // Both tabs end on the one live session.
        var cookieOfFirst = RefreshCookieOf(responses[0]);
        Assert.Equal(cookieOfFirst, RefreshCookieOf(responses[1]));
        var live = await harness.Backend.Sessions.GetAsync(cookieOfFirst!);
        Assert.NotNull(live);
        Assert.False(live.IsRotated);

        await AssertOnlyTheWinnersSuccessorRemainsAsync(harness, cookieOfFirst!);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Refreshes_sent_at_the_same_moment_both_succeed_and_nothing_is_revoked(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, Slow);
        var session = await harness.SignInAsync();
        var otherDevice = await harness.SignInAsync();

        // Both read the session before either one's first write lands, on a busy machine too: the
        // hold keeps each write back until the other refresh has come to one of its own.
        harness.HoldWrites(letThrough: 0);
        var responses = await Task.WhenAll(harness.RefreshAsync(session), harness.RefreshAsync(session));

        await AssertAllOkAsync(responses);
        Assert.NotNull(await harness.Backend.Sessions.GetAsync(otherDevice));
        var cookieOfFirst = RefreshCookieOf(responses[0]);
        Assert.Equal(cookieOfFirst, RefreshCookieOf(responses[1]));
        Assert.NotNull(await harness.Backend.Sessions.GetAsync(cookieOfFirst!));

        await AssertOnlyTheWinnersSuccessorRemainsAsync(harness, cookieOfFirst!);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task The_old_cookie_forwarded_for_a_locked_user_is_refused(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, StoreLatency.None);
        var session = await harness.SignInAsync();
        var rotated = await harness.RefreshAsync(session);
        Assert.Equal(HttpStatusCode.OK, rotated.StatusCode);
        var successor = RefreshCookieOf(rotated)!;

        // Locked after the rotation, with the sessions still in place: the lock has not reached them yet.
        await harness.LockUserAsync();
        var forwarded = await harness.RefreshAsync(session);

        await AssertRefusedAsync(forwarded, "user_locked");
        Assert.Null(await harness.Backend.Sessions.GetAsync(successor));
    }

    // ── /exchange ─────────────────────────────────────────────────────────────

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Concurrent_exchanges_of_one_nonce_give_one_session(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, Slow);
        var nonce = await harness.CompletedNonceAsync(await harness.SignInAsync());

        var first = harness.ExchangeAsync(nonce);
        await Task.Delay(TimeSpan.FromMilliseconds(100));
        var second = harness.ExchangeAsync(nonce);
        var responses = await Task.WhenAll(first, second);

        Assert.Single(responses, response => response.StatusCode == HttpStatusCode.OK);
        var refused = Assert.Single(responses, response => response.StatusCode == HttpStatusCode.NotFound);
        Assert.Equal("token_invalid", (await refused.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        Assert.Single(responses, response => RefreshCookieOf(response) is not null);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_locked_users_exchange_is_refused(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, StoreLatency.None);
        var nonce = await harness.CompletedNonceAsync(await harness.SignInAsync());

        // Locked between the callback and the exchange, with the session still in place.
        await harness.LockUserAsync();
        var response = await harness.ExchangeAsync(nonce);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Null(RefreshCookieOf(response));
        Assert.Equal("token_invalid", (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task An_exchange_whose_session_is_gone_is_refused(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, StoreLatency.None);
        var session = await harness.SignInAsync();
        var nonce = await harness.CompletedNonceAsync(session);

        // Signed out everywhere between the callback and the exchange.
        await harness.Backend.Sessions.DeleteAllForUserAsync(harness.User.UserId);
        var response = await harness.ExchangeAsync(nonce);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Null(RefreshCookieOf(response));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task An_exchange_of_an_unlocked_user_still_signs_in(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, StoreLatency.None);
        var session = await harness.SignInAsync();
        var nonce = await harness.CompletedNonceAsync(session);

        var response = await harness.ExchangeAsync(nonce);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(session, RefreshCookieOf(response));
        Assert.False(string.IsNullOrEmpty((await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accessToken").GetString()));
    }

    // ── /register ─────────────────────────────────────────────────────────────

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Concurrent_registrations_of_one_state_make_one_sign_in(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, Slow);
        var pended = await harness.PendedRegistrationAsync();

        // The second confirmation arrives while the first is still writing its session: the state
        // has been read by both, and with a read followed by a delete both would be let through.
        var first = harness.RegisterAsync(pended);
        await Task.Delay(TimeSpan.FromMilliseconds(100));
        var second = harness.RegisterAsync(pended);
        var responses = await Task.WhenAll(first, second);

        await AssertOneSignInAsync(harness, responses);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Registrations_sent_at_the_same_moment_make_one_sign_in(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, Slow);
        var pended = await harness.PendedRegistrationAsync();

        var responses = await Task.WhenAll(harness.RegisterAsync(pended), harness.RegisterAsync(pended));

        await AssertOneSignInAsync(harness, responses);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_registration_signs_the_person_in_and_spends_the_state(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, StoreLatency.None);
        var pended = await harness.PendedRegistrationAsync();

        var response = await harness.RegisterAsync(pended);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.NotNull(RefreshCookieOf(response));
        Assert.Null(await harness.Backend.States.GetRegistrationAsync(pended.Key));
        var created = await harness.Users.GetByEmailAsync(NewcomerEmail);
        Assert.Equal("Grace", created?.Name);

        // The state works once: a second confirmation is told it is gone, and makes no second session.
        var again = await harness.RegisterAsync(pended);
        Assert.Equal(HttpStatusCode.BadRequest, again.StatusCode);
        Assert.Equal("token_invalid", (await again.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        Assert.Single(harness.SessionsMadeByTheApp);
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task A_registration_that_finds_the_account_locked_spends_the_state(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, StoreLatency.None);
        var pended = await harness.PendedRegistrationAsync();

        // The address gained an account, locked, between the callback and the confirmation.
        await harness.Users.CreateAsync(new AuthStackUser
        {
            UserId = "user-2",
            Email = NewcomerEmail,
            Name = "Grace",
            CreatedAt = DateTimeOffset.UtcNow.ToString("O"),
            LastLoginAt = DateTimeOffset.UtcNow.ToString("O"),
            LockedAt = DateTimeOffset.UtcNow.ToString("O"),
        });
        var response = await harness.RegisterAsync(pended);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Null(RefreshCookieOf(response));
        Assert.Null(await harness.Backend.States.GetRegistrationAsync(pended.Key));
        Assert.Empty(harness.SessionsMadeByTheApp);
    }

    // ── /logout ───────────────────────────────────────────────────────────────

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Logout_with_a_rotated_cookie_ends_the_session_that_replaced_it(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, StoreLatency.None);
        var session = await harness.SignInAsync();
        var rotated = await harness.RefreshAsync(session);
        var successor = RefreshCookieOf(rotated)!;

        // The browser still holds the cookie from before the rotation: the refresh response that
        // would have replaced it was lost, or has not landed yet.
        var response = await harness.LogoutAsync(session);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Null(await harness.Backend.Sessions.GetAsync(successor));
        Assert.Null(await harness.Backend.Sessions.GetAsync(session));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Logout_follows_a_chain_of_rotations_to_the_live_session(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, StoreLatency.None);
        var session = await harness.SignInAsync();
        var second = RefreshCookieOf(await harness.RefreshAsync(session))!;
        var third = RefreshCookieOf(await harness.RefreshAsync(second))!;

        await harness.LogoutAsync(session);

        Assert.Null(await harness.Backend.Sessions.GetAsync(third));
        Assert.Null(await harness.Backend.Sessions.GetAsync(second));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Logout_leaves_the_users_other_devices_signed_in(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, StoreLatency.None);
        var session = await harness.SignInAsync();
        var otherDevice = await harness.SignInAsync();
        var rotated = RefreshCookieOf(await harness.RefreshAsync(session))!;

        await harness.LogoutAsync(session);

        Assert.Null(await harness.Backend.Sessions.GetAsync(rotated));
        Assert.NotNull(await harness.Backend.Sessions.GetAsync(otherDevice));
    }

    [SkippableTheory]
    [MemberData(nameof(Backends))]
    public async Task Logout_calls_the_hook_once_for_the_whole_chain(StoreKind kind)
    {
        await using var harness = await Harness.StartAsync(kind, StoreLatency.None);
        var session = await harness.SignInAsync();
        await harness.RefreshAsync(session);

        await harness.LogoutAsync(session);

        var call = Assert.Single(harness.Web.Hooks.LogoutCalls);
        Assert.Equal(harness.User.UserId, call.UserId);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /// <summary>Each of two crossed refreshes made a successor, and the one that lost the swap deleted
    /// its own: a successor nobody holds would otherwise stay live for the whole idle lifetime, once
    /// for every lost race.</summary>
    private static async Task AssertOnlyTheWinnersSuccessorRemainsAsync(Harness harness, string winnersSuccessor)
    {
        Assert.Equal(2, harness.SessionsMadeByTheApp.Count);

        var remaining = new List<string>();
        foreach (var sessionId in harness.SessionsMadeByTheApp)
            if (await harness.Backend.Sessions.GetAsync(sessionId) is not null)
                remaining.Add(sessionId);

        Assert.Equal([winnersSuccessor], remaining);
    }

    /// <summary>Two confirmations of one pending registration: one signs the person in, once, and the
    /// other is told the state is gone. A second 200 would be a second session, and the hook run again
    /// for a person it had already welcomed.</summary>
    private static async Task AssertOneSignInAsync(Harness harness, HttpResponseMessage[] responses)
    {
        Assert.Single(responses, response => response.StatusCode == HttpStatusCode.OK);
        var refused = Assert.Single(responses, response => response.StatusCode == HttpStatusCode.BadRequest);
        Assert.Equal("token_invalid", (await refused.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

        Assert.Single(responses, response => RefreshCookieOf(response) is not null);
        Assert.Single(harness.SessionsMadeByTheApp);
        var call = Assert.Single(harness.Web.Hooks.SignInCalls);
        Assert.True(call.IsNew);
        Assert.NotNull(await harness.Users.GetByEmailAsync(NewcomerEmail));
    }

    /// <summary>Every response is a 200; one that is not says what it was, so a failure on a busy
    /// machine shows why and not only that.</summary>
    private static async Task AssertAllOkAsync(IEnumerable<HttpResponseMessage> responses)
    {
        foreach (var response in responses)
            Assert.True(
                response.StatusCode == HttpStatusCode.OK,
                $"Expected 200, got {(int)response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
    }

    /// <summary>A refused refresh is a 401 whose body names why.</summary>
    private static async Task AssertRefusedAsync(HttpResponseMessage response, string expectedCode)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(expectedCode, body.GetProperty("error").GetString());
    }

    /// <summary>The value of the refresh cookie a response sets, or null when it sets none (a
    /// cookie it clears has no value).</summary>
    private static string? RefreshCookieOf(HttpResponseMessage response)
    {
        const string prefix = "auth_rt=";
        if (!response.Headers.TryGetValues("Set-Cookie", out var headers)) return null;

        return headers
            .Select(header => header.Split(';')[0].Trim())
            .Where(cookie => cookie.StartsWith(prefix, StringComparison.Ordinal))
            .Select(cookie => cookie[prefix.Length..])
            .FirstOrDefault(value => value.Length > 0);
    }

    /// <summary>The test host with the session and state stores of one backend behind a latency, and a
    /// signed-in user to work with. Each request goes out on a client of its own, with the cookie it is
    /// to carry: two tabs of one browser.</summary>
    private sealed class Harness : IAsyncDisposable
    {
        private readonly LatentSessionStore _appSessions;

        private Harness(TestWebApp web, StoreBackend backend, LatentSessionStore appSessions, IAuthStackUserStore users, AuthStackUser user)
        {
            Web = web;
            Backend = backend;
            _appSessions = appSessions;
            Users = users;
            User = user;
        }

        public TestWebApp Web { get; }

        /// <summary>The ids of the sessions the endpoints made, as opposed to the ones a test seeded.</summary>
        public IReadOnlyCollection<string> SessionsMadeByTheApp => _appSessions.CreatedSessionIds;

        /// <summary>The stores as the test sees them, without the latency.</summary>
        public StoreBackend Backend { get; }

        public AuthStackUser User { get; }

        public IAuthStackUserStore Users { get; }

        public static async Task<Harness> StartAsync(StoreKind kind, StoreLatency latency)
        {
            var backend = await StoreBackend.CreateAsync(kind);
            var appSessions = new LatentSessionStore(backend.Sessions, latency);
            var web = await TestWebApp.CreateAsync(services: services =>
            {
                services.AddSingleton<IAuthStackSessionStore>(appSessions);
                services.AddSingleton<IAuthStackStateStore>(new LatentStateStore(backend.States, latency));
            });

            using var scope = web.GetServiceScope();
            var users = scope.ServiceProvider.GetRequiredService<IAuthStackUserStore>();
            var now = DateTimeOffset.UtcNow.ToString("O");
            var user = await users.CreateAsync(new AuthStackUser
            {
                UserId = "user-1",
                Email = "ada@example.com",
                Name = "Ada",
                CreatedAt = now,
                LastLoginAt = now,
            });
            return new Harness(web, backend, appSessions, users, user);
        }

        /// <summary>A live session of the user, as a sign-in leaves it. Made on the store itself, so it takes no time.</summary>
        public async Task<string> SignInAsync()
        {
            var sessionId = RandomId();
            await Backend.Sessions.CreateAsync(User.UserId, sessionId, "test", DateTimeOffset.UtcNow.ToString("O"));
            return sessionId;
        }

        /// <summary>A completed sign-in waiting to be redeemed at /exchange, as the callback leaves it.</summary>
        public async Task<string> CompletedNonceAsync(string sessionId)
        {
            var nonce = RandomId();
            await Backend.States.SaveSignInAsync(nonce, new CompletedSignIn(User.UserId, sessionId, null));
            return nonce;
        }

        /// <summary>A new user's verified sign-in waiting to be confirmed at /register, as the callback
        /// leaves it: the state carries the verified address, and no account exists yet. It is kept
        /// under a key derived from the state and the browser's registration cookie.</summary>
        public async Task<PendedRegistration> PendedRegistrationAsync()
        {
            var pended = new PendedRegistration(RandomId(), RandomId());
            await Backend.States.SaveRegistrationAsync(
                pended.Key,
                new PendingRegistration("test", new AuthStackUserInfo(NewcomerEmail, "Grace H", EmailVerification.VerifiedClaim, "subject-grace")));
            return pended;
        }

        /// <summary>Holds the endpoints' session writes from here on, after letting the first
        /// <paramref name="letThrough"/> go (<see cref="WriteHold"/>).</summary>
        public WriteHold HoldWrites(int letThrough) => _appSessions.HoldWrites(letThrough);

        /// <summary>Locks the user without touching their sessions, which is where a lock stands for the
        /// moment before it has reached them.</summary>
        public async Task LockUserAsync()
        {
            User.LockedAt = DateTimeOffset.UtcNow.ToString("O");
            await Users.SaveAsync(User);
        }

        public Task<HttpResponseMessage> RefreshAsync(string cookie) => SendAsync(HttpMethod.Post, "/authstack/refresh", cookie);

        public Task<HttpResponseMessage> LogoutAsync(string cookie) => SendAsync(HttpMethod.Post, "/authstack/logout", cookie);

        public Task<HttpResponseMessage> ExchangeAsync(string nonce) =>
            SendAsync(HttpMethod.Post, "/authstack/exchange", cookie: null, JsonContent.Create(new { state = nonce }));

        /// <summary>Confirms the registration from the browser it was pended for, which holds its cookie.</summary>
        public Task<HttpResponseMessage> RegisterAsync(PendedRegistration pended, string name = "Grace") =>
            SendAsync(HttpMethod.Post, "/authstack/register", cookie: null,
                JsonContent.Create(new { state = pended.State, name }), registrationCookie: pended.Binding);

        public async ValueTask DisposeAsync()
        {
            await Web.DisposeAsync();
            await Backend.DisposeAsync();
        }

        private async Task<HttpResponseMessage> SendAsync(
            HttpMethod method, string path, string? cookie, HttpContent? content = null, string? registrationCookie = null)
        {
            using var client = Web.CreateBareClient();
            using var request = new HttpRequestMessage(method, path) { Content = content };
            if (cookie is not null)
                request.Headers.Add("Cookie", $"auth_rt={cookie}");
            if (registrationCookie is not null)
                request.Headers.Add("Cookie", $"auth_registration={registrationCookie}");
            return await client.SendAsync(request);
        }

        private static string RandomId() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
    }

    /// <summary>A registration waiting for its person: the state their URL carries, the secret in their
    /// registration cookie, and the key the two give in the state store.</summary>
    private sealed record PendedRegistration(string State, string Binding)
    {
        public string Key => RegistrationBinding.StoreKey(State, Binding);
    }
}
