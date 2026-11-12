using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Providers.Google;
using AuthStackId.AuthStack.Providers.Oidc;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Moq;

namespace AuthStackId.AuthStack.Tests.Providers;

/// <summary>Google and the generic OIDC provider hand their own discovery URL and HTTP client to
/// the base class, which fetches the keys again from there when an id_token names a key it lacks.
/// Microsoft's case is in <see cref="MicrosoftOAuthProviderTests"/>, with its own token rules.</summary>
public class SigningKeyRolloverTests
{
    private const string ClientId = "client-id";

    private static readonly RsaSecurityKey OldKey = FakeOidcServer.NewKey("old-key");
    private static readonly RsaSecurityKey NewKey = FakeOidcServer.NewKey("new-key");

    [Theory]
    [InlineData("google", "https://accounts.google.com")]
    [InlineData("okta", "https://dev-1.okta.example")]
    public async Task Signs_in_with_a_key_the_provider_added_after_the_last_fetch(string providerId, string issuer)
    {
        var server = new FakeOidcServer(issuer)
        {
            KeysResponse = number => Task.FromResult(number == 1
                ? FakeOidcServer.Jwks(OldKey)
                : FakeOidcServer.Jwks(OldKey, NewKey)),
            IdToken = BuildIdToken(issuer)
        };
        var options = CreateOptions(providerId, server.MetadataAddress);
        OidcProvider provider = providerId == "google"
            ? new GoogleOAuthProvider(server.ClientFactory(), options)
            : new GenericOidcProvider(providerId, server.ClientFactory(), options);

        var result = await provider.ExchangeCodeAsync("code", "https://app.example.com/authstack/oauth/callback");

        Assert.Equal("person@example.com", result.Email);
    }

    private static IOptionsMonitor<AuthStackOptions> CreateOptions(string providerId, string metadataAddress)
    {
        var options = new AuthStackOptions
        {
            Providers = new Dictionary<string, ProviderEntry>
            {
                [providerId] = new()
                {
                    Type            = "oidc",
                    ClientId        = ClientId,
                    ClientSecret    = "client-secret",
                    MetadataAddress = metadataAddress
                }
            }
        };
        var monitor = new Mock<IOptionsMonitor<AuthStackOptions>>();
        monitor.Setup(m => m.CurrentValue).Returns(options);
        return monitor.Object;
    }

    private static string BuildIdToken(string issuer) =>
        new JwtSecurityTokenHandler().CreateEncodedJwt(new SecurityTokenDescriptor
        {
            Subject = new ClaimsIdentity(
            [
                new Claim("email",          "person@example.com"),
                new Claim("email_verified", "true"),
                new Claim("sub",            "subject-1")
            ]),
            Issuer             = issuer,
            Audience           = ClientId,
            Expires            = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(NewKey, SecurityAlgorithms.RsaSha256)
        });
}
