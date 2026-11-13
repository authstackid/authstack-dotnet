using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using AuthStackId.AuthStack.Email;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>A locked address gets no email from magic-link send or the passkey code request, and it
/// must not be told apart from one that does: the same answer, the same store calls, and the same
/// time, which it spends waiting as long as building and sending the email takes.</summary>
[Collection(TimingCollection.Name)]
public class LockedAddressSendTests
{
    private const string MagicLinkSend = "/authstack/magic-link/send";
    private const string PasskeyCode = "/authstack/passkey/register/code";

    // Twice the default, so a locked address that waits the measured time can't be mistaken for one
    // that waits the default.
    private static readonly TimeSpan SendTime = EmailSendTime.Default * 2;

    // A timer may fire a little early, and two requests that do the same work still differ by what
    // the scheduler does, more so on a busy CI runner.
    private static readonly TimeSpan EarlyTimer = TimeSpan.FromMilliseconds(50);
    private static readonly TimeSpan Tolerance = TimeSpan.FromMilliseconds(200);

    public static TheoryData<string> Endpoints => [MagicLinkSend, PasskeyCode];

    public static TheoryData<string, string> EndpointsWithTheirWrite => new()
    {
        { MagicLinkSend, "IAuthStackMagicLinkStore.StoreAsync" },
        { PasskeyCode, "IAuthStackChallengeStore.PutEmailCodeAsync" },
    };

    [Theory]
    [MemberData(nameof(EndpointsWithTheirWrite))]
    public async Task A_locked_address_makes_the_same_store_calls_as_an_unlocked_one(string endpoint, string write)
    {
        var recorder = new StoreCallRecorder();
        await using var web = await CreateAppAsync(recorder.RecordStores);
        await PasskeyEndpointsTests.SeedUserAsync(web, "known@example.com");
        await PasskeyEndpointsTests.SeedUserAsync(web, "locked@example.com", lockedAt: DateTimeOffset.UtcNow.ToString("O"));
        recorder.TakeCalls();

        await PostAsync(web, endpoint, "known@example.com");
        var unlocked = recorder.TakeCalls();
        await PostAsync(web, endpoint, "locked@example.com");
        var locked = recorder.TakeCalls();

        Assert.Contains(write, unlocked);
        Assert.Equal(unlocked, locked);
        Assert.Single(web.EmailSender!.Sent);
    }

    [Theory]
    [MemberData(nameof(Endpoints))]
    public async Task Once_a_send_is_measured_a_locked_address_answers_after_as_long_as_an_unlocked_one(string endpoint)
    {
        await using var web = await CreateAppAsync();
        web.EmailSender!.Delay = SendTime;
        await PasskeyEndpointsTests.SeedUserAsync(web, "known@example.com");
        await PasskeyEndpointsTests.SeedUserAsync(web, "locked@example.com", lockedAt: DateTimeOffset.UtcNow.ToString("O"));
        // The first send warms the endpoint up, so the timed ones below pay no start-up cost, and it is
        // the first send measured.
        await PostAsync(web, endpoint, "first@example.com");

        var unlocked = await TimeAsync(() => PostAsync(web, endpoint, "known@example.com"));
        var locked = await TimeAsync(() => PostAsync(web, endpoint, "locked@example.com"));

        Assert.InRange(unlocked, SendTime - EarlyTimer, TimeSpan.MaxValue);
        Assert.InRange(locked, unlocked - Tolerance, unlocked + Tolerance);
        Assert.Equal(2, web.EmailSender.Sent.Count);
    }

    [Theory]
    [MemberData(nameof(Endpoints))]
    public async Task Before_any_send_is_measured_a_locked_address_waits_the_default(string endpoint)
    {
        await using var web = await CreateAppAsync();
        await PasskeyEndpointsTests.SeedUserAsync(web, "locked@example.com", lockedAt: DateTimeOffset.UtcNow.ToString("O"));
        // An address refused as invalid warms the endpoint up without sending, so nothing is measured.
        var invalid = await web.Client.PostAsJsonAsync(endpoint, new { email = "not an address" });
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);

        var locked = await TimeAsync(() => PostAsync(web, endpoint, "locked@example.com"));

        Assert.Empty(web.EmailSender!.Sent);
        Assert.InRange(locked, EmailSendTime.Default - EarlyTimer, EmailSendTime.Default + Tolerance);
    }

    private static Task<TestWebApp> CreateAppAsync(Action<IServiceCollection>? services = null) =>
        TestWebApp.CreateAsync(includeMagicLink: true, includePasskeys: true, services: services);

    private static async Task PostAsync(TestWebApp web, string endpoint, string email)
    {
        var response = await web.Client.PostAsJsonAsync(endpoint, new { email });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static async Task<TimeSpan> TimeAsync(Func<Task> request)
    {
        var started = Stopwatch.GetTimestamp();
        await request();
        return Stopwatch.GetElapsedTime(started);
    }
}
