using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Exceptions;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers.Oidc;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Moq;

namespace AuthStackId.AuthStack.Tests.Providers;

public class OidcProviderTests
{
    private static readonly RsaSecurityKey TestKey;
    private static readonly RsaSecurityKey RolledKey   = FakeOidcServer.NewKey("rolled-key");
    private static readonly RsaSecurityKey UnlistedKey = FakeOidcServer.NewKey("unlisted-key");
    private static readonly TimeSpan BackgroundFetchWait = TimeSpan.FromSeconds(10);
    private const string TestIssuer   = "https://test.issuer";
    private const string TestAudience = "test-client-id";

    static OidcProviderTests()
    {
        TestKey = new RsaSecurityKey(RSA.Create(2048)) { KeyId = "test-key" };
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static IOptionsMonitor<AuthStackOptions> CreateOptions(
        string? issuerOverride = null, string? scopes = null)
    {
        var entry = new ProviderEntry
        {
            Type           = "oidc",
            ClientId       = TestAudience,
            ClientSecret   = "secret",
            IssuerOverride = issuerOverride,
            Scopes         = scopes ?? "openid email profile"
        };
        var opts = new AuthStackOptions
        {
            Providers = new Dictionary<string, ProviderEntry> { ["test-oidc"] = entry }
        };
        var monitor = new Mock<IOptionsMonitor<AuthStackOptions>>();
        monitor.Setup(m => m.CurrentValue).Returns(opts);
        return monitor.Object;
    }

    private static string BuildIdToken(
        string issuer, string audience, string email,
        // Verified by default: every test that is not about verification needs a token that passes
        // it. Pass null explicitly to omit the claim.
        string? nonce = null, bool? emailVerified = true,
        string? name = null, string? givenName = null, string? familyName = null,
        DateTime? expires = null, RsaSecurityKey? signingKey = null)
    {
        var claims = new List<Claim>
        {
            new("email", email),
            new("sub",   "user-123")
        };
        if (nonce         is not null) claims.Add(new("nonce",          nonce));
        if (emailVerified is not null) claims.Add(new("email_verified", emailVerified.Value.ToString().ToLower()));
        if (name          is not null) claims.Add(new("name",           name));
        if (givenName     is not null) claims.Add(new("given_name",     givenName));
        if (familyName    is not null) claims.Add(new("family_name",    familyName));

        return new JwtSecurityTokenHandler().CreateEncodedJwt(new SecurityTokenDescriptor
        {
            Subject            = new ClaimsIdentity(claims),
            Issuer             = issuer,
            Audience           = audience,
            Expires            = expires ?? DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(signingKey ?? TestKey, SecurityAlgorithms.RsaSha256)
        });
    }

    /// <summary>Creates a TestableOidcProvider whose provider serves <see cref="TestKey"/> and
    /// answers the token request with <paramref name="idToken"/>.</summary>
    private static TestableOidcProvider CreateProvider(string idToken, IOptionsMonitor<AuthStackOptions>? opts = null) =>
        new(new FakeOidcServer(TestIssuer, TestKey) { IdToken = idToken }, opts ?? CreateOptions());

    // ── Tests ─────────────────────────────────────────────────────────────────

    [Fact]
    public async Task ExchangeCodeAsync_ValidToken_ReturnsUserInfo()
    {
        var provider = CreateProvider(BuildIdToken(TestIssuer, TestAudience, "user@example.com", name: "Test User"));

        var result = await provider.ExchangeCodeAsync("code", "https://example.com/cb");

        Assert.Equal("user@example.com", result.Email);
        Assert.Equal("Test User", result.Name);
    }

    [Fact]
    public async Task ExchangeCodeAsync_NonceMismatch_Throws()
    {
        var provider = CreateProvider(BuildIdToken(TestIssuer, TestAudience, "user@example.com", nonce: "correct-nonce"));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb", oidcNonce: "wrong-nonce"));
    }

    [Fact]
    public async Task ExchangeCodeAsync_MissingNonceClaim_WhenNonceExpected_Throws()
    {
        var provider = CreateProvider(BuildIdToken(TestIssuer, TestAudience, "user@example.com"));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb", oidcNonce: "expected-nonce"));
    }

    [Fact]
    public async Task Refuses_when_email_verified_is_false()
    {
        var provider = CreateProvider(BuildIdToken(TestIssuer, TestAudience, "user@example.com", emailVerified: false));

        await Assert.ThrowsAsync<EmailVerificationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));
    }

    /// <summary>
    /// The fix. An absent claim used to be treated as trust, which let any provider that does not
    /// send it assert any address at all.
    /// </summary>
    [Fact]
    public async Task Refuses_when_email_verified_is_absent()
    {
        var provider = CreateProvider(
            BuildIdToken(TestIssuer, TestAudience, "user@example.com", emailVerified: null));

        await Assert.ThrowsAsync<EmailVerificationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));
    }

    [Fact]
    public async Task Reports_the_verification_basis_and_subject()
    {
        var provider = CreateProvider(BuildIdToken(TestIssuer, TestAudience, "user@example.com"));

        var result = await provider.ExchangeCodeAsync("code", "https://example.com/cb");

        Assert.Equal(EmailVerification.VerifiedClaim, result.VerifiedBy);
        Assert.Equal("user-123", result.Subject);
    }

    [Fact]
    public async Task ExchangeCodeAsync_NameFallback_GivenPlusFamily()
    {
        var provider = CreateProvider(
            BuildIdToken(TestIssuer, TestAudience, "user@example.com", givenName: "Jane", familyName: "Doe"));

        var result = await provider.ExchangeCodeAsync("code", "https://example.com/cb");

        Assert.Equal("Jane Doe", result.Name);
    }

    [Fact]
    public async Task ExchangeCodeAsync_NameFallback_PreferredUsername_WhenNameAbsent()
    {
        var claims = new List<Claim>
        {
            new("email",              "user@example.com"),
            new("email_verified",     "true"),
            new("preferred_username", "jdoe"),
            new("sub",                "u1")
        };
        var token = new JwtSecurityTokenHandler().CreateEncodedJwt(new SecurityTokenDescriptor
        {
            Subject            = new ClaimsIdentity(claims),
            Issuer             = TestIssuer,
            Audience           = TestAudience,
            Expires            = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(TestKey, SecurityAlgorithms.RsaSha256)
        });
        var provider = CreateProvider(token);

        var result = await provider.ExchangeCodeAsync("code", "https://example.com/cb");

        Assert.Equal("jdoe", result.Name);
    }

    [Fact]
    public async Task ExchangeCodeAsync_NoEmailClaim_IsRefusedEvenWithAPreferredUsername()
    {
        // email_verified vouches for the email claim. A username is not an address the provider
        // checked, and a generic provider may let people pick theirs, so it is never taken for one.
        var claims = new List<Claim>
        {
            new("email_verified",     "true"),
            new("preferred_username", "victim@example.com"),
            new("sub",                "u1")
        };
        var token = new JwtSecurityTokenHandler().CreateEncodedJwt(new SecurityTokenDescriptor
        {
            Subject            = new ClaimsIdentity(claims),
            Issuer             = TestIssuer,
            Audience           = TestAudience,
            Expires            = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(TestKey, SecurityAlgorithms.RsaSha256)
        });
        var provider = CreateProvider(token);

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));

        Assert.Contains("missing the email claim", failure.Message);
    }

    [Fact]
    public async Task ExchangeCodeAsync_IssuerOverride_AcceptsOverriddenIssuer()
    {
        var idToken = BuildIdToken("https://different.issuer", TestAudience, "user@example.com");
        var provider = CreateProvider(idToken, CreateOptions(issuerOverride: "https://different.issuer"));

        var result = await provider.ExchangeCodeAsync("code", "https://example.com/cb");

        Assert.Equal("user@example.com", result.Email);
    }

    [Fact]
    public async Task ExchangeCodeAsync_IssuerOverride_RejectsNonMatchingIssuer()
    {
        var idToken = BuildIdToken("https://different.issuer", TestAudience, "user@example.com");
        var provider = CreateProvider(idToken); // no override → expects TestIssuer

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));
    }

    [Fact]
    public async Task ExchangeCodeAsync_WithCodeVerifier_IncludesItInTokenRequest()
    {
        var server   = new FakeOidcServer(TestIssuer, TestKey) { IdToken = BuildIdToken(TestIssuer, TestAudience, "u@e.com") };
        var provider = new TestableOidcProvider(server, CreateOptions());

        await provider.ExchangeCodeAsync("code", "https://example.com/cb", codeVerifier: "my-verifier");

        Assert.Contains("code_verifier=my-verifier", server.LastTokenRequestBody);
    }

    [Fact]
    public async Task ExchangeCodeAsync_WithoutCodeVerifier_OmitsItFromTokenRequest()
    {
        var server   = new FakeOidcServer(TestIssuer, TestKey) { IdToken = BuildIdToken(TestIssuer, TestAudience, "u@e.com") };
        var provider = new TestableOidcProvider(server, CreateOptions());

        await provider.ExchangeCodeAsync("code", "https://example.com/cb");

        Assert.DoesNotContain("code_verifier", server.LastTokenRequestBody);
    }

    [Fact]
    public void BuildAuthorizationUrl_IncludesPkceParams_WhenChallengeProvided()
    {
        var provider = CreateProvider(idToken: "");

        var url = provider.BuildAuthorizationUrl("https://app.example.com/cb", "state-xyz", codeChallenge: "ch-abc");

        Assert.Contains("code_challenge=ch-abc", url);
        Assert.Contains("code_challenge_method=S256", url);
    }

    [Fact]
    public void BuildAuthorizationUrl_OmitsPkceParams_WhenChallengeIsNull()
    {
        var provider = CreateProvider(idToken: "");

        var url = provider.BuildAuthorizationUrl("https://app.example.com/cb", "state-xyz");

        Assert.DoesNotContain("code_challenge", url);
        Assert.DoesNotContain("code_challenge_method", url);
    }

    [Fact]
    public void BuildAuthorizationUrl_IncludesNonce_WhenProvided()
    {
        var provider = CreateProvider(idToken: "");

        var url = provider.BuildAuthorizationUrl("https://app/cb", "s", oidcNonce: "n123");

        Assert.Contains("nonce=n123", url);
    }

    [Fact]
    public void BuildAuthorizationUrl_OmitsNonce_WhenNull()
    {
        var provider = CreateProvider(idToken: "");

        var url = provider.BuildAuthorizationUrl("https://app/cb", "s");

        Assert.DoesNotContain("nonce=", url);
    }

    [Fact]
    public void BuildAuthorizationUrl_UsesCustomScopes()
    {
        var provider = CreateProvider(idToken: "", CreateOptions(scopes: "openid email profile offline_access"));

        var url = provider.BuildAuthorizationUrl("https://app/cb", "s");

        Assert.Contains("offline_access", url);
    }

    // ── Keys the cached configuration lacks ──────────────────────────────────
    //
    // Counting the requests to the keys URL: the first fetch fills the manager's cache. An id_token
    // naming a key the cache lacks makes one more, the provider's own, and asks the manager to
    // refresh, which makes another in the background. The tests wait for that one before counting.

    /// <summary>A provider that served only <see cref="TestKey"/> on the first fetch and has added
    /// <see cref="RolledKey"/> since, answering the token request with a token signed by it.</summary>
    private static FakeOidcServer RollingServer() =>
        new(TestIssuer)
        {
            KeysResponse = number => Task.FromResult(number == 1
                ? FakeOidcServer.Jwks(TestKey)
                : FakeOidcServer.Jwks(TestKey, RolledKey)),
            IdToken = BuildIdToken(TestIssuer, TestAudience, "user@example.com", signingKey: RolledKey)
        };

    /// <summary>A provider that serves only <see cref="TestKey"/>, answering the token request with a
    /// token signed by a key it never lists.</summary>
    private static FakeOidcServer ServerWithoutTheKey() =>
        new(TestIssuer, TestKey)
        {
            IdToken = BuildIdToken(TestIssuer, TestAudience, "user@example.com", signingKey: UnlistedKey)
        };

    [Fact]
    public async Task Signs_in_with_a_key_the_provider_added_after_the_last_fetch()
    {
        var provider = new TestableOidcProvider(RollingServer(), CreateOptions());

        var result = await provider.ExchangeCodeAsync("code", "https://example.com/cb");

        Assert.Equal("user@example.com", result.Email);
    }

    [Fact]
    public async Task Asks_the_configuration_manager_to_fetch_the_new_keys_too()
    {
        var server   = RollingServer();
        var provider = new TestableOidcProvider(server, CreateOptions());

        await provider.ExchangeCodeAsync("code", "https://example.com/cb");

        await server.KeyRequestArrived(3).WaitAsync(BackgroundFetchWait);
    }

    [Fact]
    public async Task Sign_ins_that_arrive_together_share_one_fetch()
    {
        var server  = RollingServer();
        var rolled  = server.KeysResponse;
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        server.KeysResponse = async number =>
        {
            if (number > 1)
                await release.Task;
            return await rolled(number);
        };
        var provider = new TestableOidcProvider(server, CreateOptions());

        var signIns = Enumerable.Range(0, 5)
            .Select(_ => provider.ExchangeCodeAsync("code", "https://example.com/cb"))
            .ToArray();
        await server.KeyRequestArrived(3).WaitAsync(BackgroundFetchWait);
        release.SetResult();
        var results = await Task.WhenAll(signIns);

        Assert.All(results, result => Assert.Equal("user@example.com", result.Email));
        Assert.Equal(3, server.KeyRequests);
    }

    [Fact]
    public async Task Refuses_a_key_no_fetch_lists_after_one_extra_fetch()
    {
        var server   = ServerWithoutTheKey();
        var provider = new TestableOidcProvider(server, CreateOptions());

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));
        await server.KeyRequestArrived(3).WaitAsync(BackgroundFetchWait);
        for (var attempt = 0; attempt < 3; attempt++)
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                provider.ExchangeCodeAsync("code", "https://example.com/cb"));

        Assert.IsType<SecurityTokenSignatureKeyNotFoundException>(failure.InnerException);
        Assert.Equal(3, server.KeyRequests);
    }

    [Fact]
    public async Task Fetches_the_keys_again_once_five_minutes_have_passed()
    {
        var clock    = new TestTimeProvider();
        var server   = ServerWithoutTheKey();
        var provider = new TestableOidcProvider(server, CreateOptions(), clock);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));
        await server.KeyRequestArrived(3).WaitAsync(BackgroundFetchWait);

        clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromSeconds(1));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));
        var beforeFiveMinutes = server.KeyRequests;
        clock.Advance(TimeSpan.FromSeconds(1));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));

        Assert.Equal(3, beforeFiveMinutes);
        Assert.Equal(4, server.KeyRequests);
    }

    [Theory]
    [InlineData(HttpStatusCode.InternalServerError, "")]
    [InlineData(HttpStatusCode.OK, "{ not a key set")]
    public async Task A_failed_fetch_refuses_the_sign_in_and_is_not_repeated_within_five_minutes(
        HttpStatusCode status, string body)
    {
        var server = RollingServer();
        server.KeysResponse = number => Task.FromResult(number == 1
            ? FakeOidcServer.Jwks(TestKey)
            : new HttpResponseMessage(status) { Content = new StringContent(body) });
        var provider = new TestableOidcProvider(server, CreateOptions());

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));
        await server.KeyRequestArrived(3).WaitAsync(BackgroundFetchWait);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));

        Assert.IsType<SecurityTokenSignatureKeyNotFoundException>(failure.InnerException);
        Assert.Equal(3, server.KeyRequests);
    }

    [Theory]
    [InlineData("<html><body>Service unavailable</body></html>")]
    [InlineData("[]")]
    public async Task A_discovery_document_that_is_not_json_refuses_the_sign_in_and_is_not_fetched_again_within_five_minutes(
        string body)
    {
        var server = RollingServer();
        server.DiscoveryResponse = number => number == 1
            ? server.Discovery()
            : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) };
        var provider = new TestableOidcProvider(server, CreateOptions());

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));
        await server.DiscoveryRequestArrived(3).WaitAsync(BackgroundFetchWait);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provider.ExchangeCodeAsync("code", "https://example.com/cb"));

        Assert.IsType<SecurityTokenSignatureKeyNotFoundException>(failure.InnerException);
        Assert.Equal(3, server.DiscoveryRequests);
    }
}

/// <summary>OidcProvider subclass served by a <see cref="FakeOidcServer"/>, with the clock that
/// times its key fetches given by the test.</summary>
internal sealed class TestableOidcProvider : OidcProvider
{
    public TestableOidcProvider(
        FakeOidcServer server,
        IOptionsMonitor<AuthStackOptions> options,
        TimeProvider? time = null)
        : base(
            metadataAddress: server.MetadataAddress,
            metadataClient: new HttpClient(server, disposeHandler: false),
            entry: options.CurrentValue.Providers["test-oidc"],
            http: server.ClientFactory(),
            optionsMonitor: options,
            logger: null,
            time: time ?? TimeProvider.System)
    { }

    public override string Name => "test-oidc";
}
