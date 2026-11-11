using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using AuthStackId.AuthStack.Models;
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

    public static TheoryData<StoreKind> Backends => new()
    {
        StoreKind.InMemory,
        StoreKind.EfCore,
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
        // successor would not exist yet for it to be forwarded to: it arrives between the two writes.
        var first = harness.RefreshAsync(session);
        await Task.Delay(Slow.Write * 1.5);
        var second = harness.RefreshAsync(session);
        var responses = await Task.WhenAll(first, second);

        Assert.All(responses, response => Assert.Equal(HttpStatusCode.OK, response.StatusCode));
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

        var responses = await Task.WhenAll(harness.RefreshAsync(session), harness.RefreshAsync(session));

        Assert.All(responses, response => Assert.Equal(HttpStatusCode.OK, response.StatusCode));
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

        private IAuthStackUserStore Users { get; }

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
            await Backend.States.CreateAsync(nonce);
            await Backend.States.CompleteAsync(nonce, User.UserId, sessionId);
            return nonce;
        }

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
            SendAsync(HttpMethod.Get, $"/authstack/exchange?state={Uri.EscapeDataString(nonce)}", cookie: null);

        public async ValueTask DisposeAsync()
        {
            await Web.DisposeAsync();
            await Backend.DisposeAsync();
        }

        private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, string? cookie)
        {
            using var client = Web.CreateBareClient();
            using var request = new HttpRequestMessage(method, path);
            if (cookie is not null)
                request.Headers.Add("Cookie", $"auth_rt={cookie}");
            return await client.SendAsync(request);
        }

        private static string RandomId() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
    }
}
