using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Moq;

namespace AuthStackId.AuthStack.Tests.Providers;

/// <summary>An OpenID Connect provider served from memory: its discovery document, its signing keys
/// and its token endpoint, so a provider runs its real pipeline, discovery and key fetches included.
/// </summary>
/// <remarks>Every fetch of the discovery document gets the same answer, so a background refresh the
/// configuration manager starts on its own clock changes nothing a test relies on.</remarks>
internal sealed class FakeOidcServer : HttpMessageHandler
{
    private readonly ConcurrentDictionary<int, TaskCompletionSource> _keyRequestArrived = new();
    private int _keyRequests;

    /// <param name="issuer">The provider's issuer; its URLs are built on it.</param>
    /// <param name="keys">The keys served on every request to the keys URL, unless
    /// <see cref="KeysResponse"/> is set.</param>
    public FakeOidcServer(string issuer, params RsaSecurityKey[] keys)
    {
        Issuer       = issuer;
        KeysResponse = _ => Task.FromResult(Jwks(keys));
    }

    public string Issuer { get; }

    public string MetadataAddress => $"{Issuer}/.well-known/openid-configuration";

    private string JwksUri => $"{Issuer}/jwks";

    private string TokenEndpoint => $"{Issuer}/token";

    /// <summary>The answer to a request to the keys URL, by the request's number, counted from 1.</summary>
    public Func<int, Task<HttpResponseMessage>> KeysResponse { get; set; }

    /// <summary>The id_token the token endpoint answers with.</summary>
    public string IdToken { get; set; } = string.Empty;

    /// <summary>The body of the last request to the token endpoint.</summary>
    public string? LastTokenRequestBody { get; private set; }

    /// <summary>How many requests the keys URL has had.</summary>
    public int KeyRequests => Volatile.Read(ref _keyRequests);

    public static RsaSecurityKey NewKey(string keyId) => new(RSA.Create(2048)) { KeyId = keyId };

    /// <summary>A response with a key set holding the public half of each key.</summary>
    public static HttpResponseMessage Jwks(params RsaSecurityKey[] keys) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(JwksJson(keys), Encoding.UTF8, "application/json")
        };

    /// <summary>A key set holding the public half of each key.</summary>
    public static string JwksJson(params RsaSecurityKey[] keys) =>
        JsonSerializer.Serialize(new
        {
            keys = keys.Select(key =>
            {
                var rsa = key.Rsa.ExportParameters(includePrivateParameters: false);
                return new
                {
                    kty = "RSA",
                    use = "sig",
                    alg = "RS256",
                    kid = key.KeyId,
                    n   = Base64UrlEncoder.Encode(rsa.Modulus),
                    e   = Base64UrlEncoder.Encode(rsa.Exponent)
                };
            })
        });

    /// <summary>Completes once the keys URL has had its <paramref name="number"/>th request.</summary>
    public Task KeyRequestArrived(int number) => ArrivalOf(number).Task;

    /// <summary>A factory whose every client, named or not, is served by this provider.</summary>
    public IHttpClientFactory ClientFactory()
    {
        var factory = new Mock<IHttpClientFactory>();
        factory.Setup(f => f.CreateClient(It.IsAny<string>()))
               .Returns(() => new HttpClient(this, disposeHandler: false));
        return factory.Object;
    }

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var url = request.RequestUri!.ToString();
        if (url == MetadataAddress)
            return Json(new
            {
                issuer                 = Issuer,
                authorization_endpoint = $"{Issuer}/authorize",
                token_endpoint         = TokenEndpoint,
                jwks_uri               = JwksUri,
                response_types_supported              = new[] { "code" },
                subject_types_supported               = new[] { "public" },
                id_token_signing_alg_values_supported = new[] { "RS256" }
            });

        if (url == JwksUri)
        {
            var number = Interlocked.Increment(ref _keyRequests);
            ArrivalOf(number).TrySetResult();
            return await KeysResponse(number);
        }

        if (url == TokenEndpoint)
        {
            LastTokenRequestBody = await request.Content!.ReadAsStringAsync(cancellationToken);
            return Json(new { id_token = IdToken });
        }

        return new HttpResponseMessage(HttpStatusCode.NotFound);
    }

    private TaskCompletionSource ArrivalOf(int number) =>
        _keyRequestArrived.GetOrAdd(number, _ => new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));

    private static HttpResponseMessage Json(object body) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json")
        };
}
