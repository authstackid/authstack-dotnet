using System.Net;
using System.Net.Http.Json;
using AuthStackId.AuthStack.Licensing;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>The <c>X-AuthStack</c> header every AuthStack response carries, and the license key
/// behind what it says.</summary>
public sealed class LicenseHeaderTests : IDisposable
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

    // The build's release day, a week before the clock, so a paid key's answer doesn't depend on the day the tests run.
    private static readonly ReleaseDate Released = new(new DateOnly(2027, 1, 8));

    private readonly LicenseTestKeys _keys = new();

    public void Dispose() => _keys.Dispose();

    /// <summary>An app with every sign-in method and the admin area on, so the sweep reaches every route,
    /// that trusts the test key, was released on <see cref="Released"/> and keeps the time the test gives it.</summary>
    private Task<TestWebApp> CreateAsync(
        string? licenseKey,
        TestTimeProvider? clock = null,
        CapturingLoggerProvider? logs = null,
        Action<WebApplication>? configureApp = null,
        Action<IServiceCollection>? more = null,
        string prefix = "authstack") =>
        TestWebApp.CreateAsync(
            prefix: prefix,
            includeMagicLink: true,
            includePasskeys: true,
            admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)),
            logs: logs,
            configureApp: configureApp,
            extraConfig: licenseKey is null
                ? null
                : new Dictionary<string, string?> { ["AuthStack:LicenseKey"] = licenseKey },
            services: services =>
            {
                services.AddSingleton(_keys.Trusted);
                services.AddSingleton(Released);
                services.AddSingleton<TimeProvider>(clock ?? StartedAt(Now));
                more?.Invoke(services);
            });

    private static TestTimeProvider StartedAt(DateTimeOffset now)
    {
        var clock = new TestTimeProvider();
        clock.Advance(now - clock.GetUtcNow());
        return clock;
    }

    public static TheoryData<string> States => ["ok", "unregistered", "expired"];

    private string KeyFor(string state) => state switch
    {
        "ok" => _keys.MintPaid(Released.Start.AddDays(30)),
        "expired" => _keys.Mint("community", Now.AddDays(-1)),
        _ => string.Empty,
    };

    [Theory]
    [MemberData(nameof(States))]
    public async Task Every_route_answers_with_the_header_for_the_state_of_the_key(string state)
    {
        await using var web = await CreateAsync(KeyFor(state));
        using var client = web.CreateUncheckedClient();

        var swept = 0;
        foreach (var route in web.Routes.Where(r => r.RoutePattern.RawText!.TrimStart('/').StartsWith("authstack", StringComparison.Ordinal)))
        {
            foreach (var method in MethodsOf(route))
            {
                using var request = new HttpRequestMessage(method, Fill(route.RoutePattern.RawText!));
                if (method != HttpMethod.Get)
                    request.Content = JsonContent.Create(new { });

                using var response = await client.SendAsync(request);

                var where = $"{method} {request.RequestUri?.PathAndQuery} answered {(int)response.StatusCode}";
                Assert.True(response.Headers.TryGetValues("X-AuthStack", out var values), $"{where} with no X-AuthStack header");
                Assert.True(state == values.Single(), $"{where} with X-AuthStack: {values.Single()}, not {state}");
                Assert.Contains("X-AuthStack", string.Join(",", response.Headers.GetValues("Access-Control-Expose-Headers")));
                swept++;
            }
        }

        // The sweep is the proof, so a sweep that found no routes proves nothing.
        Assert.True(swept > 25, $"only {swept} requests were swept");
    }

    [Fact]
    public async Task An_error_and_a_redirect_carry_the_header_too()
    {
        await using var web = await CreateAsync(KeyFor("ok"));
        using var client = web.CreateUncheckedClient();

        using var error = await client.PostAsJsonAsync("/authstack/exchange", new { state = "nope" });
        using var redirect = await client.GetAsync("/authstack/oauth/login?provider=test");

        Assert.True((int)error.StatusCode >= 400);
        Assert.Equal("ok", Assert.Single(error.Headers.GetValues("X-AuthStack")));
        Assert.Equal(HttpStatusCode.Redirect, redirect.StatusCode);
        Assert.Equal("ok", Assert.Single(redirect.Headers.GetValues("X-AuthStack")));
    }

    [Fact]
    public async Task A_cross_origin_page_can_read_the_header_beside_what_the_app_already_exposes()
    {
        await using var web = await CreateAsync(
            KeyFor("ok"),
            more: services => services.AddCors(o => o.AddDefaultPolicy(p => p
                .WithOrigins("https://app.example.com").AllowAnyHeader().AllowAnyMethod().AllowCredentials()
                .WithExposedHeaders("X-Request-Id"))),
            configureApp: app => app.UseCors());
        using var client = web.CreateUncheckedClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/authstack/providers");
        request.Headers.Add("Origin", "https://app.example.com");
        using var response = await client.SendAsync(request);

        Assert.Equal("https://app.example.com", Assert.Single(response.Headers.GetValues("Access-Control-Allow-Origin")));
        var exposed = string.Join(",", response.Headers.GetValues("Access-Control-Expose-Headers"))
            .Split(',', StringSplitOptions.TrimEntries);
        Assert.Contains("X-Request-Id", exposed);
        Assert.Contains("X-AuthStack", exposed);
        Assert.Equal("ok", Assert.Single(response.Headers.GetValues("X-AuthStack")));
    }

    [Fact]
    public async Task A_star_the_app_exposes_does_not_stand_for_the_header()
    {
        // A request that sends cookies reads * as a header literally named *, so it is not enough.
        await using var web = await CreateAsync(
            KeyFor("ok"),
            more: services => services.AddCors(o => o.AddDefaultPolicy(p => p
                .WithOrigins("https://app.example.com").AllowAnyHeader().AllowAnyMethod().WithExposedHeaders("*"))),
            configureApp: app => app.UseCors());
        using var client = web.CreateUncheckedClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/authstack/providers");
        request.Headers.Add("Origin", "https://app.example.com");
        using var response = await client.SendAsync(request);

        var exposed = string.Join(",", response.Headers.GetValues("Access-Control-Expose-Headers"))
            .Split(',', StringSplitOptions.TrimEntries);
        Assert.Contains("*", exposed);
        Assert.Contains("X-AuthStack", exposed);
    }

    [Fact]
    public async Task The_header_is_not_added_twice_when_the_app_already_exposes_it()
    {
        await using var web = await CreateAsync(
            KeyFor("ok"),
            more: services => services.AddCors(o => o.AddDefaultPolicy(p => p
                .WithOrigins("https://app.example.com").AllowAnyHeader().AllowAnyMethod().WithExposedHeaders("x-authstack"))),
            configureApp: app => app.UseCors());
        using var client = web.CreateUncheckedClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/authstack/providers");
        request.Headers.Add("Origin", "https://app.example.com");
        using var response = await client.SendAsync(request);

        var exposed = string.Join(",", response.Headers.GetValues("Access-Control-Expose-Headers"))
            .Split(',', StringSplitOptions.TrimEntries);
        Assert.Single(exposed, name => name.Equals("X-AuthStack", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task The_app_cannot_give_the_header_another_value()
    {
        // Set before the route runs, as middleware in front of it can: the response says what the
        // license says when it starts.
        await using var web = await CreateAsync(
            licenseKey: null,
            configureApp: app => app.Use((context, next) =>
            {
                context.Response.Headers["X-AuthStack"] = "ok";
                return next(context);
            }));
        using var client = web.CreateUncheckedClient();

        using var response = await client.GetAsync("/authstack/providers");

        Assert.Equal("unregistered", Assert.Single(response.Headers.GetValues("X-AuthStack")));
    }

    [Theory]
    [InlineData("authstack", "/authstack/providers")]
    [InlineData("", "/providers")]
    public async Task The_apps_own_routes_carry_no_header_and_AuthStacks_do(string prefix, string authStackPath)
    {
        await using var web = await CreateAsync(
            KeyFor("ok"),
            prefix: prefix,
            configureApp: app => app.MapGet("/hello", () => "hi"));
        using var client = web.CreateUncheckedClient();

        using var own = await client.GetAsync("/hello");
        using var authStacks = await client.GetAsync(authStackPath);

        Assert.Equal(HttpStatusCode.OK, own.StatusCode);
        Assert.False(own.Headers.Contains("X-AuthStack"));
        Assert.False(own.Headers.Contains("Access-Control-Expose-Headers"));
        Assert.Equal("ok", Assert.Single(authStacks.Headers.GetValues("X-AuthStack")));
    }

    [Fact]
    public async Task A_key_that_runs_out_while_the_app_is_up_starts_reporting_expired_and_says_so_once()
    {
        var clock = StartedAt(Now);
        var logs = new CapturingLoggerProvider("AuthStackId.AuthStack");
        await using var web = await CreateAsync(_keys.Mint("community", Now.AddDays(7)), clock, logs);
        using var client = web.CreateUncheckedClient();

        using var before = await client.GetAsync("/authstack/providers");
        clock.Advance(TimeSpan.FromDays(8));
        using var after = await client.GetAsync("/authstack/providers");
        using var again = await client.GetAsync("/authstack/providers");

        Assert.Equal("ok", Assert.Single(before.Headers.GetValues("X-AuthStack")));
        Assert.Equal("expired", Assert.Single(after.Headers.GetValues("X-AuthStack")));
        Assert.Equal("expired", Assert.Single(again.Headers.GetValues("X-AuthStack")));
        Assert.Single(logs.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("expired"));
    }

    [Fact]
    public async Task A_paid_key_keeps_working_whatever_the_clock_says()
    {
        var clock = StartedAt(Now);
        var logs = new CapturingLoggerProvider("AuthStackId.AuthStack");
        await using var web = await CreateAsync(_keys.MintPaid(Released.Start.AddDays(1)), clock, logs);
        using var client = web.CreateUncheckedClient();

        using var before = await client.GetAsync("/authstack/providers");
        clock.Advance(TimeSpan.FromDays(4000));
        using var after = await client.GetAsync("/authstack/providers");

        Assert.Equal("ok", Assert.Single(before.Headers.GetValues("X-AuthStack")));
        Assert.Equal("ok", Assert.Single(after.Headers.GetValues("X-AuthStack")));
        Assert.DoesNotContain(logs.Entries, e => e.Level == LogLevel.Warning);
    }

    [Fact]
    public async Task A_paid_key_on_a_version_released_after_its_term_says_unregistered_and_names_both_days()
    {
        // The clock set back to inside the term changes nothing: the term is compared with the release.
        var logs = new CapturingLoggerProvider("AuthStackId.AuthStack");

        await using var web = await CreateAsync(_keys.MintPaid(Released.Start.AddDays(-1)), StartedAt(Now.AddDays(-30)), logs);
        using var client = web.CreateUncheckedClient();
        using var response = await client.GetAsync("/authstack/providers");

        var warning = Assert.Single(logs.Entries, e => e.Level == LogLevel.Warning);
        Assert.Contains("released by 2027-01-07", warning.Message);
        Assert.Contains("released on 2027-01-08", warning.Message);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("unregistered", Assert.Single(response.Headers.GetValues("X-AuthStack")));
    }

    [Fact]
    public async Task A_valid_key_logs_nothing_about_the_license()
    {
        var logs = new CapturingLoggerProvider("AuthStackId.AuthStack");

        await using var web = await CreateAsync(KeyFor("ok"), logs: logs);

        Assert.DoesNotContain(logs.Entries, e => e.Message.Contains("license", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task A_missing_key_is_a_warning_at_startup_and_sign_in_still_works()
    {
        var logs = new CapturingLoggerProvider("AuthStackId.AuthStack");

        await using var web = await CreateAsync(licenseKey: null, logs: logs);
        using var client = web.CreateUncheckedClient();
        using var response = await client.GetAsync("/authstack/providers");

        var warning = Assert.Single(logs.Entries, e => e.Level == LogLevel.Warning);
        Assert.Contains("No license key is set", warning.Message);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData("garbage")]
    [InlineData("eyJhIjoxfQ.AAAA")]
    public async Task A_key_that_cannot_be_read_is_a_warning_and_never_a_failure(string key)
    {
        var logs = new CapturingLoggerProvider("AuthStackId.AuthStack");

        await using var web = await CreateAsync(key, logs: logs);
        using var client = web.CreateUncheckedClient();
        using var response = await client.GetAsync("/authstack/providers");

        Assert.Single(logs.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("license"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("unregistered", Assert.Single(response.Headers.GetValues("X-AuthStack")));
    }

    [Fact]
    public async Task An_expired_key_is_a_warning_and_the_header_says_expired()
    {
        var logs = new CapturingLoggerProvider("AuthStackId.AuthStack");

        await using var web = await CreateAsync(KeyFor("expired"), logs: logs);
        using var client = web.CreateUncheckedClient();
        using var response = await client.GetAsync("/authstack/providers");

        var warning = Assert.Single(logs.Entries, e => e.Level == LogLevel.Warning);
        Assert.Contains("expired", warning.Message);
        Assert.Equal("expired", Assert.Single(response.Headers.GetValues("X-AuthStack")));
    }

    [Fact]
    public async Task The_key_itself_is_never_logged()
    {
        var logs = new CapturingLoggerProvider();
        var key = _keys.Mint("community", Now.AddDays(-1));

        await using var web = await CreateAsync(key, logs: logs);
        using var client = web.CreateUncheckedClient();
        using var response = await client.GetAsync("/authstack/providers");

        Assert.Null(logs.FindLeak(key));
        Assert.Null(logs.FindLeak(key[..key.IndexOf('.')]));
    }

    [Fact]
    public async Task A_key_from_a_build_that_trusts_none_is_refused_as_unknown()
    {
        var logs = new CapturingLoggerProvider("AuthStackId.AuthStack");

        await using var web = await CreateAsync(
            KeyFor("ok"),
            logs: logs,
            more: services => services.AddSingleton(TrustedLicenseKeys.FromHex(null)));
        using var client = web.CreateUncheckedClient();
        using var response = await client.GetAsync("/authstack/providers");

        Assert.Equal("unregistered", Assert.Single(response.Headers.GetValues("X-AuthStack")));
        Assert.Contains("does not trust", Assert.Single(logs.Entries, e => e.Level == LogLevel.Warning).Message);
    }

    private static IEnumerable<HttpMethod> MethodsOf(RouteEndpoint route) =>
        route.Metadata.GetMetadata<HttpMethodMetadata>() is { HttpMethods.Count: > 0 } metadata
            ? metadata.HttpMethods.Select(method => new HttpMethod(method))
            : [HttpMethod.Get];

    /// <summary>A route template as a path: each <c>{name}</c> filled with a word, and a catch-all
    /// with a file name.</summary>
    private static string Fill(string template)
    {
        var path = System.Text.RegularExpressions.Regex.Replace(template, @"\{\*[^}]*\}", "index.html");
        path = System.Text.RegularExpressions.Regex.Replace(path, @"\{[^}]*\}", "x");
        return path.StartsWith('/') ? path : "/" + path;
    }
}
