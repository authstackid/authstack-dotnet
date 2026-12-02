using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Models;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>The routes that read a JSON body answer one that is missing, isn't JSON or doesn't read
/// in the contract's error shape, and read it with AuthStack's own JSON options.</summary>
public class JsonBodyTests
{
    private const string Missing = "A JSON body is required.";
    private const string NotJson = "The body must be sent as application/json.";
    private const string Unreadable = "The body isn't JSON this route can read.";

    private static readonly (string Method, string Path)[] Routes =
    [
        ("POST", "/authstack/exchange"),
        ("POST", "/authstack/register"),
        ("POST", "/authstack/magic-link/send"),
        ("POST", "/authstack/magic-link/verify"),
        ("POST", "/authstack/passkey/register/complete"),
        ("POST", "/authstack/passkey/login/complete"),
        ("PATCH", "/authstack/passkey/devices/any-credential"),
        ("POST", "/authstack/saml/discover"),
    ];

    private static readonly string[] BadBodyKinds = ["none", "empty", "text/plain", "unparseable", "an array", "null", "UTF-16", "invalid UTF-8"];

    public static TheoryData<string, string, string> BadBodies()
    {
        var data = new TheoryData<string, string, string>();
        foreach (var (method, path) in Routes)
            foreach (var kind in BadBodyKinds)
                data.Add(method, path, kind);
        return data;
    }

    [Theory]
    [MemberData(nameof(BadBodies))]
    public async Task A_body_that_cannot_be_read_answers_validation_error_saying_why(string method, string path, string kind)
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true, includePasskeys: true);
        using var request = new HttpRequestMessage(new HttpMethod(method), path) { Content = ContentOf(kind) };

        var response = await web.Client.SendAsync(request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("validation_error", body.GetProperty("error").GetString());
        Assert.Equal(MessageFor(kind), body.GetProperty("message").GetString());
    }

    [Fact]
    public async Task A_body_sent_as_text_plain_is_not_read_even_when_it_is_valid_JSON()
    {
        // A form on another site can post text/plain with no preflight, so such a body must not act.
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);
        using var content = new StringContent("""{"email":"a@example.com"}""", Encoding.UTF8, "text/plain");

        var response = await web.Client.PostAsync("/authstack/magic-link/send", content);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(web.EmailSender!.Sent);
    }

    [Theory]
    [InlineData("bogus")]
    [InlineData("utf-7")]
    [InlineData("")]
    [InlineData("\"utf-8\"")]
    [InlineData("utf-16")]
    public async Task A_body_is_read_as_UTF_8_whatever_charset_it_names(string charset)
    {
        await using var web = await TestWebApp.CreateAsync(includeMagicLink: true);
        using var content = WithContentType(
            new StringContent("""{"email":"a@example.com"}""", Encoding.UTF8), $"application/json; charset={charset}");

        var response = await web.Client.PostAsync("/authstack/magic-link/send", content);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task The_app_s_own_JSON_naming_policy_does_not_change_what_a_route_reads()
    {
        // The frontend sends challengeId. An app that reads snake case for its own API would look for
        // challenge_id, and the passkey ceremonies would fail as if the challenge were unknown.
        await using var web = await TestWebApp.CreateAsync(
            includeMagicLink: true,
            includePasskeys: true,
            services: s => s.Configure<JsonOptions>(o => o.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower));
        using var authenticator = new TestAuthenticator();
        await PasskeyEndpointsTests.AddPasskeyAsync(web, authenticator, "a@example.com");

        var response = await PasskeyEndpointsTests.SignInAsync(web, authenticator);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task A_body_over_the_size_limit_answers_413_in_the_error_shape()
    {
        // Kestrel stops reading at its size limit with a 413 BadHttpRequestException; the test server
        // has no limit, so the body here throws it.
        var context = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(),
        };
        context.Request.ContentType = "application/json";
        context.Request.ContentLength = 100;
        context.Request.Body = new UnreadableStream(
            new BadHttpRequestException("Request body too large.", StatusCodes.Status413PayloadTooLarge));
        context.Response.Body = new MemoryStream();

        // BindAsync doesn't look at the parameter.
        var json = await JsonBody<MagicLinkVerifyRequest>.BindAsync(context, parameter: null!);
        Assert.True(json!.Failed);
        await json.Error.ExecuteAsync(context);

        Assert.Equal(StatusCodes.Status413PayloadTooLarge, context.Response.StatusCode);
        context.Response.Body.Position = 0;
        var body = await JsonSerializer.DeserializeAsync<JsonElement>(context.Response.Body);
        Assert.Equal("validation_error", body.GetProperty("error").GetString());
    }

    private static HttpContent? ContentOf(string kind) => kind switch
    {
        "none" => null,
        "empty" => new StringContent("", Encoding.UTF8, "application/json"),
        "text/plain" => new StringContent("{}", Encoding.UTF8, "text/plain"),
        "unparseable" => new StringContent("{", Encoding.UTF8, "application/json"),
        "an array" => new StringContent("[]", Encoding.UTF8, "application/json"),
        "null" => new StringContent("null", Encoding.UTF8, "application/json"),
        "UTF-16" => WithContentType(new ByteArrayContent(Encoding.Unicode.GetBytes("{}")), "application/json; charset=utf-16"),
        "invalid UTF-8" => WithContentType(new ByteArrayContent(InvalidUtf8InEveryField()), "application/json"),
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "No such kind of bad body."),
    };

    private static string MessageFor(string kind) => kind switch
    {
        "none" or "empty" => Missing,
        "text/plain" => NotJson,
        _ => Unreadable,
    };

    // A byte that is no UTF-8 in every string field the seven routes read, so each route meets it.
    private static byte[] InvalidUtf8InEveryField()
    {
        var body = new List<byte>((byte[])[.. "{"u8]);
        string[] fields = ["state", "verifier", "name", "email", "token", "challengeId"];
        for (var i = 0; i < fields.Length; i++)
        {
            body.AddRange(Encoding.UTF8.GetBytes((i == 0 ? "" : ",") + $"\"{fields[i]}\":\""));
            body.Add(0xFF);
            body.Add((byte)'"');
        }
        body.Add((byte)'}');
        return [.. body];
    }

    // Unvalidated, so a malformed charset such as an empty one reaches the server as written.
    private static HttpContent WithContentType(HttpContent content, string contentType)
    {
        content.Headers.Remove("Content-Type");
        content.Headers.TryAddWithoutValidation("Content-Type", contentType);
        return content;
    }

    /// <summary>A request body whose every read fails with the given exception.</summary>
    private sealed class UnreadableStream(Exception failure) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => throw failure;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => throw failure;
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => throw failure;
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
