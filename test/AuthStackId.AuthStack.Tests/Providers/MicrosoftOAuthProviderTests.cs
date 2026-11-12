using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Exceptions;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Providers;
using AuthStackId.AuthStack.Providers.Microsoft;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Moq;
using Moq.Protected;

namespace AuthStackId.AuthStack.Tests.Providers;

/// <summary>
/// Drives real Microsoft id_tokens through the whole exchange — discovery, JWKS, signature,
/// issuer, then the verification rules — rather than calling the provider's hooks directly.
/// </summary>
/// <remarks>
/// Microsoft sends no <c>email_verified</c> claim for any account, so every one of these tokens
/// would be refused by the base rule. What is under test is the resolution order that stands in
/// for it, and the order is only meaningful against a token the rest of the pipeline accepted.
/// </remarks>
public class MicrosoftOAuthProviderTests
{
    private const string ClientId       = "test-client-id";
    private const string KeyId          = "test-signing-key";
    private const string ConsumerTenant = "9188040d-6c67-4c5b-b112-36a304b66dad";
    private const string OrgTenant      = "11111111-2222-3333-4444-555555555555";
    private const string OurTenant      = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    private static readonly RSA SigningRsa = RSA.Create(2048);
    private static readonly RsaSecurityKey SigningKey = new(SigningRsa) { KeyId = KeyId };

    // ── Building a Microsoft sign-in ──────────────────────────────────────────

    private static string IssuerFor(string tenantId) =>
        $"https://login.microsoftonline.com/{tenantId}/v2.0";

    private static string BuildIdToken(
        string tenantId,
        string? email       = "person@example.com",
        string? domainOwnerVerified = null,
        string? preferredUsername = null,
        string? objectId    = "oid-stable-id",
        string? subject     = "sub-pairwise-id",
        string? issuer      = null,
        RsaSecurityKey? signingKey = null)
    {
        var claims = new List<Claim> { new("tid", tenantId) };
        if (email is not null) claims.Add(new("email", email));
        if (preferredUsername is not null) claims.Add(new("preferred_username", preferredUsername));
        if (domainOwnerVerified is not null) claims.Add(new("xms_edov", domainOwnerVerified));
        if (objectId is not null) claims.Add(new("oid", objectId));
        if (subject  is not null) claims.Add(new("sub", subject));

        return new JwtSecurityTokenHandler().CreateEncodedJwt(new SecurityTokenDescriptor
        {
            Subject            = new ClaimsIdentity(claims),
            Issuer             = issuer ?? IssuerFor(tenantId),
            Audience           = ClientId,
            Expires            = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(signingKey ?? SigningKey, SecurityAlgorithms.RsaSha256)
        });
    }

    /// <summary>Serves the discovery document, the signing keys and the token endpoint, so the
    /// provider runs its real pipeline and nothing has to be stubbed inside it.</summary>
    /// <param name="keyAddedAfterFirstFetch">A key served beside <see cref="SigningKey"/> on every
    /// request to the keys URL after the first, as when Microsoft rolls its keys.</param>
    private static MicrosoftOAuthProvider CreateProvider(
        string idToken, string tenant = "common", List<HttpRequestMessage>? observedRequests = null,
        RsaSecurityKey? keyAddedAfterFirstFetch = null)
    {
        var keyRequests = 0;
        string Jwks() =>
            Interlocked.Increment(ref keyRequests) == 1 || keyAddedAfterFirstFetch is null
                ? FakeOidcServer.JwksJson(SigningKey)
                : FakeOidcServer.JwksJson(SigningKey, keyAddedAfterFirstFetch);

        // Mirrors the shape Microsoft actually serves on the multi-tenant endpoint, down to the
        // templated issuer — which is why the provider validates the issuer itself rather than
        // comparing against this value.
        var discovery = JsonSerializer.Serialize(new
        {
            issuer                 = "https://login.microsoftonline.com/{tenantid}/v2.0",
            authorization_endpoint = $"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize",
            token_endpoint         = $"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
            jwks_uri               = $"https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys",
            response_types_supported = new[] { "code" },
            subject_types_supported  = new[] { "pairwise" },
            id_token_signing_alg_values_supported = new[] { "RS256" }
        });

        var tokenResponse = JsonSerializer.Serialize(new { id_token = idToken });

        var handler = new Mock<HttpMessageHandler>();
        handler.Protected()
            .Setup<Task<HttpResponseMessage>>("SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(), ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync((HttpRequestMessage request, CancellationToken _) =>
            {
                observedRequests?.Add(request);
                var url  = request.RequestUri!.ToString();
                var body =
                    url.Contains("openid-configuration", StringComparison.Ordinal) ? discovery
                    : url.Contains("/keys", StringComparison.Ordinal)              ? Jwks()
                    : tokenResponse;

                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(body, Encoding.UTF8, "application/json")
                };
            });

        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(f => f.CreateClient(It.IsAny<string>()))
               .Returns(() => new HttpClient(handler.Object));

        var options = new AuthStackOptions
        {
            Providers = new Dictionary<string, ProviderEntry>
            {
                ["microsoft"] = new()
                {
                    Type         = "oidc",
                    ClientId     = ClientId,
                    ClientSecret = "test-client-secret",
                    Tenant       = tenant
                }
            }
        };
        var monitor = new Mock<IOptionsMonitor<AuthStackOptions>>();
        monitor.Setup(m => m.CurrentValue).Returns(options);

        return new MicrosoftOAuthProvider(factory.Object, monitor.Object, Mock.Of<ILogger<MicrosoftOAuthProvider>>());
    }

    private static Task<AuthStackUserInfo> ExchangeAsync(MicrosoftOAuthProvider provider) =>
        provider.ExchangeCodeAsync("any-code", "https://app.example.com/authstack/oauth/callback");

    // ── The attack this whole change exists to stop ───────────────────────────

    [Fact]
    public async Task Refuses_an_organizational_token_asserting_an_address_the_tenant_has_not_proven()
    {
        // nOAuth: an attacker with any Entra tenant sets a user's mail attribute to someone else's
        // address. Everything about the token is valid — signature, audience, lifetime, a real
        // Microsoft issuer. Only the absence of xms_edov separates it from a genuine sign-in.
        var provider = CreateProvider(BuildIdToken(OrgTenant, email: "admin@codesense.dev"));

        var ex = await Assert.ThrowsAsync<EmailVerificationException>(() => ExchangeAsync(provider));

        Assert.Equal("microsoft", ex.Provider);
        Assert.Contains("xms_edov", ex.Reason);
    }

    // ── Signing keys ──────────────────────────────────────────────────────────

    [Fact]
    public async Task Signs_in_with_a_key_microsoft_added_after_the_last_fetch()
    {
        var addedKey = new RsaSecurityKey(RSA.Create(2048)) { KeyId = "added-signing-key" };
        var provider = CreateProvider(
            BuildIdToken(OrgTenant, domainOwnerVerified: "true", signingKey: addedKey),
            keyAddedAfterFirstFetch: addedKey);

        var info = await ExchangeAsync(provider);

        Assert.Equal("person@example.com", info.Email);
    }

    // ── Resolution order on "common" ──────────────────────────────────────────

    [Fact]
    public async Task Accepts_an_organizational_token_whose_tenant_proved_it_owns_the_domain()
    {
        var provider = CreateProvider(BuildIdToken(OrgTenant, domainOwnerVerified: "true"));

        var info = await ExchangeAsync(provider);

        Assert.Equal(EmailVerification.DomainOwnerVerified, info.VerifiedBy);
    }

    [Fact]
    public async Task Refuses_an_organizational_token_whose_domain_ownership_claim_is_false()
    {
        var provider = CreateProvider(BuildIdToken(OrgTenant, domainOwnerVerified: "false"));

        await Assert.ThrowsAsync<EmailVerificationException>(() => ExchangeAsync(provider));
    }

    [Fact]
    public async Task Accepts_a_personal_account_on_the_consumer_tenant_without_any_edov_claim()
    {
        // Microsoft verifies an MSA address at account creation and it cannot be pointed at an
        // address the holder does not control, so the tenant itself is the proof.
        var provider = CreateProvider(BuildIdToken(ConsumerTenant, email: "person@outlook.com"));

        var info = await ExchangeAsync(provider);

        Assert.Equal(EmailVerification.TenantRestricted, info.VerifiedBy);
    }

    [Fact]
    public async Task Takes_the_preferred_username_as_the_address_when_the_token_has_no_email()
    {
        // Personal and federated accounts can come without an email claim; the sign-in name is the address.
        var provider = CreateProvider(
            BuildIdToken(ConsumerTenant, email: null, preferredUsername: "person@outlook.com"));

        var info = await ExchangeAsync(provider);

        Assert.Equal("person@outlook.com", info.Email);
    }

    [Fact]
    public async Task Prefers_the_email_claim_to_the_preferred_username()
    {
        var provider = CreateProvider(
            BuildIdToken(ConsumerTenant, email: "person@outlook.com", preferredUsername: "alias@outlook.com"));

        var info = await ExchangeAsync(provider);

        Assert.Equal("person@outlook.com", info.Email);
    }

    [Fact]
    public async Task Refuses_a_token_with_neither_an_email_nor_a_preferred_username()
    {
        var provider = CreateProvider(BuildIdToken(ConsumerTenant, email: null));

        await Assert.ThrowsAsync<InvalidOperationException>(() => ExchangeAsync(provider));
    }

    [Fact]
    public async Task Accepts_a_personal_account_even_when_the_edov_claim_says_false()
    {
        // The order matters: a false xms_edov must fall through to the tid check rather than
        // short-circuit to a refusal, or personal accounts break the moment Entra starts sending it.
        var provider = CreateProvider(
            BuildIdToken(ConsumerTenant, email: "person@outlook.com", domainOwnerVerified: "false"));

        var info = await ExchangeAsync(provider);

        Assert.Equal(EmailVerification.TenantRestricted, info.VerifiedBy);
    }

    [Fact]
    public async Task Takes_the_subject_from_oid_rather_than_the_pairwise_sub()
    {
        // sub is unique per (user, application), so re-registering the app would change it for
        // every user at once and make every returning user look like a different identity.
        var provider = CreateProvider(BuildIdToken(ConsumerTenant, objectId: "the-oid", subject: "the-sub"));

        var info = await ExchangeAsync(provider);

        Assert.Equal("the-oid", info.Subject);
    }

    [Fact]
    public async Task Refuses_a_token_with_no_oid_claim_to_record()
    {
        var provider = CreateProvider(
            BuildIdToken(ConsumerTenant, objectId: null, subject: "sub-would-have-been-wrong"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => ExchangeAsync(provider));
    }

    // ── Pinned to one named tenant ────────────────────────────────────────────

    [Fact]
    public async Task Accepts_the_named_tenant_it_is_pinned_to()
    {
        var provider = CreateProvider(BuildIdToken(OurTenant), tenant: OurTenant);

        var info = await ExchangeAsync(provider);

        Assert.Equal(EmailVerification.TenantRestricted, info.VerifiedBy);
    }

    [Fact]
    public async Task Refuses_a_different_tenant_when_pinned_to_a_named_one()
    {
        // Refused at the issuer, before any verification rule runs — the pinned provider has no
        // business accepting a token minted by a tenant it was not configured for.
        var provider = CreateProvider(BuildIdToken(OrgTenant), tenant: OurTenant);

        await Assert.ThrowsAsync<InvalidOperationException>(() => ExchangeAsync(provider));
    }

    [Fact]
    public async Task Refuses_a_consumer_tenant_token_when_pinned_to_a_named_tenant()
    {
        var provider = CreateProvider(BuildIdToken(ConsumerTenant), tenant: OurTenant);

        await Assert.ThrowsAsync<InvalidOperationException>(() => ExchangeAsync(provider));
    }

    // ── Issuer shape ──────────────────────────────────────────────────────────

    [Fact]
    public async Task Refuses_an_issuer_that_is_not_microsoft()
    {
        // A tenant id alone proves nothing if anyone may mint the token carrying it.
        var provider = CreateProvider(
            BuildIdToken(ConsumerTenant, issuer: "https://login.microsoftonline.com.evil.test/x/v2.0"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => ExchangeAsync(provider));
    }

    // ── Authorization URL ─────────────────────────────────────────────────────

    [Fact]
    public void Authorization_url_asks_for_the_code_flow_with_response_mode_query()
    {
        var provider = CreateProvider(BuildIdToken(ConsumerTenant));

        var url = provider.BuildAuthorizationUrl(
            "https://app.example.com/authstack/oauth/callback", "state-value");

        Assert.StartsWith("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?", url);
        Assert.Contains("client_id=test-client-id", url);
        Assert.Contains("response_type=code", url);
        Assert.Contains("state=state-value", url);
        // Microsoft-specific: the default form_post would not reach a GET callback.
        Assert.EndsWith("&response_mode=query", url);
    }

    [Fact]
    public void Authorization_url_carries_the_nonce_and_the_pkce_challenge()
    {
        var provider = CreateProvider(BuildIdToken(ConsumerTenant));

        var url = provider.BuildAuthorizationUrl(
            "https://app.example.com/authstack/oauth/callback", "state-value",
            oidcNonce: "nonce-value", codeChallenge: "challenge-value");

        Assert.Contains("nonce=nonce-value", url);
        Assert.Contains("code_challenge=challenge-value", url);
        Assert.Contains("code_challenge_method=S256", url);
    }

    // ── Identity and revocation ───────────────────────────────────────────────

    [Fact]
    public void Is_named_for_the_configuration_key_it_reads()
    {
        // GetEntry() indexes Providers by this name, and the endpoint uses it for the Identities
        // map, so the two are the same string or neither works.
        Assert.Equal("microsoft", CreateProvider(BuildIdToken(ConsumerTenant)).Name);
    }

    [Fact]
    public async Task Revoking_a_token_sends_nothing_to_microsoft()
    {
        // The stored token is AuthStack's own session id, not Microsoft's refresh token, so there
        // is nothing to revoke upstream. It has to complete rather than throw: logout calls it.
        var requests  = new List<HttpRequestMessage>();
        var provider  = CreateProvider(BuildIdToken(ConsumerTenant), observedRequests: requests);

        await provider.RevokeTokenAsync("refresh-token-123");

        Assert.Empty(requests);
    }
}
