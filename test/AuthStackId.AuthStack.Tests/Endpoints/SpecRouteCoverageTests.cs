using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Tests.TestSupport;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>The routes the backend maps against the endpoint contract's operations: each endpoint test
/// checks the answers of the routes it calls (<see cref="SpecCheckingHandler"/>), and this checks that
/// no operation is left unmapped and no route is mapped that the contract doesn't have.</summary>
public class SpecRouteCoverageTests
{
    private const string Spec = """
        openapi: 3.1.0
        info: { title: test, version: '1' }
        paths:
          /session:
            post:
              responses:
                '200': { description: ok }
          /devices/{id}:
            delete:
              responses:
                '204': { description: removed }
          /planned:
            get:
              x-status: planned
              responses:
                '200': { description: ok }
        """;

    private static readonly OpenApiSpec Contract = OpenApiSpec.Parse(Spec);

    private static IReadOnlyList<string> Compare(params (string Method, string Route)[] mapped) =>
        RouteCoverage.Compare(Contract, mapped, "authstack");

    [SkippableFact]
    public async Task The_backend_maps_every_operation_of_the_contract_and_no_route_it_lacks()
    {
        var spec = OpenApiSpec.Current;
        Skip.If(spec is null,
            "The endpoint contract isn't on this machine, so the routes aren't compared with it.");

        // Every sign-in method, the extension flow and the admin area on, so every route the backend has
        // is mapped. SAML's routes are mapped whatever is configured.
        await using var web = await TestWebApp.CreateAsync(
            flows: AuthFlows.Web | AuthFlows.Extension,
            includeMagicLink: true,
            includePasskeys: true,
            admin: a => a.AllowAccess(_ => ValueTask.FromResult(true)),
            extraConfig: new Dictionary<string, string?>
            {
                ["AuthStack:ExtensionRedirectUris:0"] = "https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/",
            });

        var problems = RouteCoverage.Compare(spec, RouteCoverage.Of(web.Routes), "authstack");

        Assert.True(problems.Count == 0, "The routes and the endpoint contract differ:\n  " + string.Join("\n  ", problems));
    }

    [Fact]
    public void Routes_that_match_the_contract_pass()
    {
        var problems = Compare(("POST", "/authstack/session"), ("DELETE", "/authstack/devices/{id}"));

        Assert.Empty(problems);
    }

    [Fact]
    public void An_operation_the_app_doesnt_map_fails_naming_it()
    {
        var problem = Assert.Single(Compare(("POST", "/authstack/session")));

        Assert.Equal("DELETE /devices/{id} is in the contract, and the app doesn't map it.", problem);
    }

    [Fact]
    public void An_operation_mapped_with_another_method_is_not_mapped()
    {
        var problems = Compare(("POST", "/authstack/session"), ("POST", "/authstack/devices/{id}"));

        Assert.Contains("DELETE /devices/{id} is in the contract, and the app doesn't map it.", problems);
        Assert.Contains(problems, p => p.StartsWith("POST /devices/{id} is mapped under /authstack, and the contract doesn't list it.", StringComparison.Ordinal));
    }

    [Fact]
    public void A_route_the_contract_doesnt_list_fails_naming_it()
    {
        var problem = Assert.Single(Compare(
            ("POST", "/authstack/session"), ("DELETE", "/authstack/devices/{id}"), ("GET", "/authstack/unlisted")));

        Assert.StartsWith("GET /unlisted is mapped under /authstack, and the contract doesn't list it.", problem);
    }

    [Fact]
    public void A_planned_operation_may_be_left_unmapped()
    {
        var problems = Compare(("POST", "/authstack/session"), ("DELETE", "/authstack/devices/{id}"));

        Assert.DoesNotContain(problems, p => p.Contains("/planned", StringComparison.Ordinal));
    }

    [Fact]
    public void A_planned_operation_the_app_maps_fails()
    {
        var problem = Assert.Single(Compare(
            ("POST", "/authstack/session"), ("DELETE", "/authstack/devices/{id}"), ("GET", "/authstack/planned")));

        Assert.Equal("GET /planned is mapped, and the contract still marks it x-status: planned.", problem);
    }

    [Theory]
    [InlineData("GET", "/authstack/admin")]
    [InlineData("GET", "/authstack/admin/{**path}")]
    [InlineData("POST", "/authstack/admin/api/users/{userId}/lock")]
    [InlineData("GET", "/api/orders")]
    public void The_admin_area_and_the_app_s_own_routes_are_left_out(string method, string route)
    {
        var problems = Compare(("POST", "/authstack/session"), ("DELETE", "/authstack/devices/{id}"), (method, route));

        Assert.Empty(problems);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_route_that_takes_any_method_is_compared_as_star(bool emptyMethodList)
    {
        var metadata = emptyMethodList
            ? new EndpointMetadataCollection(new HttpMethodMetadata([]))
            : EndpointMetadataCollection.Empty;
        var endpoint = new RouteEndpoint(_ => Task.CompletedTask, RoutePatternFactory.Parse("/authstack/any"), 0, metadata, "any");

        var route = Assert.Single(RouteCoverage.Of([endpoint]));

        Assert.Equal(("*", "/authstack/any"), route);
        Assert.Contains(Compare(("POST", "/authstack/session"), ("DELETE", "/authstack/devices/{id}"), route),
            p => p.StartsWith("* /any is mapped under /authstack, and the contract doesn't list it.", StringComparison.Ordinal));
    }

    [Fact]
    public void A_contract_with_no_operations_fails()
    {
        var empty = OpenApiSpec.Parse("""
            openapi: 3.1.0
            info: { title: test, version: '1' }
            paths: {}
            """);

        var problems = RouteCoverage.Compare(empty, [("POST", "/authstack/session")], "authstack");

        Assert.Contains("The contract lists no operations, so there is nothing to compare the routes with.", problems);
    }

    [Fact]
    public void An_app_with_no_route_under_the_prefix_fails()
    {
        var problems = Compare(("GET", "/api/orders"));

        Assert.Contains(problems, p => p.StartsWith("The app maps no route under /authstack", StringComparison.Ordinal));
    }
}
