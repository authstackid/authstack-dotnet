using System.Net;
using System.Text;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Xunit.Sdk;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>The check every endpoint test runs against the endpoint contract
/// (<see cref="SpecCheckingHandler"/>): that it finds each kind of difference, and that it is on.</summary>
public class ContractCheckTests
{
    private const string Spec = """
        openapi: 3.1.0
        info: { title: test, version: '1' }
        paths:
          /session:
            post:
              responses:
                '200':
                  description: ok
                  content:
                    application/json:
                      schema:
                        $ref: '#/components/schemas/Session'
                '401':
                  $ref: '#/components/responses/Error'
          /sign-in:
            get:
              responses:
                '302':
                  description: to the frontend
          /planned:
            get:
              x-status: planned
              responses:
                '200':
                  description: ok
        components:
          schemas:
            Session:
              type: object
              required: [accessToken]
              properties:
                accessToken: { type: string }
                expires: { type: integer, minimum: 1 }
            ErrorResponse:
              type: object
              required: [error, message]
              properties:
                error: { type: string, enum: [sign_in_required, provider_denied] }
                message: { type: string }
          responses:
            Error:
              description: error
              content:
                application/json:
                  schema:
                    $ref: '#/components/schemas/ErrorResponse'
        """;

    /// <summary>Stands in for the test server: answers every request with one response, saying the
    /// route that answered as TestWebApp's middleware does.</summary>
    private sealed class FixedResponse(HttpStatusCode status, string route, string? json = null, string? location = null)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var response = new HttpResponseMessage(status) { RequestMessage = request };
            response.Headers.Add(SpecCheckingHandler.RouteHeader, route);
            if (json is not null)
                response.Content = new StringContent(json, Encoding.UTF8, "application/json");
            if (location is not null)
                response.Headers.Location = new Uri(location);
            return Task.FromResult(response);
        }
    }

    private static Task<HttpResponseMessage> SendAsync(
        HttpMethod method, HttpStatusCode status, string route, string? json = null, string? location = null,
        string prefix = "authstack")
    {
        var client = new HttpClient(new SpecCheckingHandler(
            new FixedResponse(status, route, json, location), OpenApiSpec.Parse(Spec), prefix))
        {
            BaseAddress = new Uri("http://localhost"),
        };
        return client.SendAsync(new HttpRequestMessage(method, "/" + route));
    }

    [Fact]
    public async Task A_response_that_matches_passes()
    {
        var response = await SendAsync(HttpMethod.Post, HttpStatusCode.OK, "authstack/session", """{"accessToken":"t","expires":5}""");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task A_status_the_operation_doesnt_list_fails()
    {
        var ex = await Assert.ThrowsAsync<XunitException>(() =>
            SendAsync(HttpMethod.Post, HttpStatusCode.Forbidden, "authstack/session", """{"error":"sign_in_required","message":"m"}"""));

        Assert.Contains("not 403", ex.Message);
    }

    [Theory]
    [InlineData("""{"expires":5}""", "accessToken")]
    [InlineData("""{"accessToken":"t","expires":0}""", "/expires")]
    [InlineData("""{"accessToken":null}""", "/accessToken")]
    public async Task A_body_that_doesnt_match_its_schema_fails_naming_where(string json, string where)
    {
        var ex = await Assert.ThrowsAsync<XunitException>(() =>
            SendAsync(HttpMethod.Post, HttpStatusCode.OK, "authstack/session", json));

        Assert.Contains(where, ex.Message);
    }

    [Fact]
    public async Task An_error_code_the_contract_doesnt_have_fails()
    {
        var ex = await Assert.ThrowsAsync<XunitException>(() =>
            SendAsync(HttpMethod.Post, HttpStatusCode.Unauthorized, "authstack/session", """{"error":"session_gone","message":"m"}"""));

        Assert.Contains("/error", ex.Message);
    }

    [Fact]
    public async Task An_empty_body_where_the_contract_gives_one_fails()
    {
        var ex = await Assert.ThrowsAsync<XunitException>(() =>
            SendAsync(HttpMethod.Post, HttpStatusCode.Unauthorized, "authstack/session"));

        Assert.Contains("body is empty", ex.Message);
    }

    [Theory]
    [InlineData("http://localhost:5173/auth/callback?error=provider_denied&provider=test", true)]
    [InlineData("http://localhost:5173/#/auth/callback?error=provider_denied", true)]
    [InlineData("http://localhost:5173/auth/callback?error=access_denied", false)]
    [InlineData("https://abcdefghijklmnop.chromiumapp.org/?error=cancelled", false)]
    public async Task A_redirect_carries_only_the_contract_s_error_codes(string location, bool matches)
    {
        var send = () => SendAsync(HttpMethod.Get, HttpStatusCode.Redirect, "authstack/sign-in", location: location);

        if (matches)
            await send();
        else
            Assert.Contains("isn't one of the contract's codes", (await Assert.ThrowsAsync<XunitException>(send)).Message);
    }

    [Theory]
    [InlineData("GET", "authstack/session", "has no GET /session")]
    [InlineData("GET", "authstack/unlisted", "has no GET /unlisted")]
    [InlineData("GET", "authstack/planned", "marks GET /planned as planned")]
    public async Task A_route_the_contract_doesnt_list_for_the_backend_fails(string method, string route, string expected)
    {
        var ex = await Assert.ThrowsAsync<XunitException>(() =>
            SendAsync(new HttpMethod(method), HttpStatusCode.OK, route, "{}"));

        Assert.Contains(expected, ex.Message);
    }

    [Theory]
    [InlineData("authstack/admin")]
    [InlineData("authstack/admin/api/users")]
    [InlineData("api/orders")]
    public async Task The_admin_area_and_the_app_s_own_routes_are_not_checked(string route)
    {
        var response = await SendAsync(HttpMethod.Get, HttpStatusCode.OK, route, "{}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task With_no_prefix_a_route_the_contract_lists_is_checked()
    {
        var ex = await Assert.ThrowsAsync<XunitException>(() =>
            SendAsync(HttpMethod.Post, HttpStatusCode.OK, "session", """{"expires":5}""", prefix: ""));

        Assert.Contains("accessToken", ex.Message);
    }

    [Theory]
    [InlineData("api/orders")]
    [InlineData("unlisted")]
    [InlineData("admin")]
    public async Task With_no_prefix_a_route_the_contract_doesnt_list_is_left_alone(string route)
    {
        // At the root an app's own routes can't be told from AuthStack's by their path.
        var response = await SendAsync(HttpMethod.Get, HttpStatusCode.OK, route, "{}", prefix: "");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [SkippableFact]
    public async Task Every_test_server_response_is_checked_against_the_real_contract()
    {
        Skip.If(OpenApiSpec.Current is null,
            "The endpoint contract isn't on this machine, so nothing is checked against it.");

        // A route under the prefix that the contract doesn't have. Answering it must fail the test
        // that made the request, which is what every other endpoint test relies on.
        await using var web = await TestWebApp.CreateAsync(
            configureApp: app => app.MapGet("/authstack/not-in-the-contract", () => Results.Ok()));

        var ex = await Assert.ThrowsAsync<XunitException>(() => web.Client.GetAsync("/authstack/not-in-the-contract"));

        Assert.Contains("has no GET /not-in-the-contract", ex.Message);
    }
}
