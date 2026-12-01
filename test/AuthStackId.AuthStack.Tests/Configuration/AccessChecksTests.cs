using System.Net;
using AuthStackId.AuthStack.Configuration;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Tests.Configuration;

public class AccessChecksTests
{
    private static DefaultHttpContext RequestFrom(IPAddress address, string? header = null, string? value = null)
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = address;
        if (header is not null)
            context.Request.Headers[header] = value;
        return context;
    }

    [Fact]
    public async Task A_request_from_the_machine_itself_is_allowed()
    {
        Assert.True(await AccessChecks.LocalRequestsOnly(RequestFrom(IPAddress.Loopback)));
        Assert.True(await AccessChecks.LocalRequestsOnly(RequestFrom(IPAddress.IPv6Loopback)));
    }

    [Fact]
    public async Task A_request_from_another_machine_is_refused()
    {
        Assert.False(await AccessChecks.LocalRequestsOnly(RequestFrom(IPAddress.Parse("203.0.113.7"))));
    }

    // A reverse proxy on the same machine connects from loopback, whoever sent the request to it.
    [Theory]
    [InlineData("X-Forwarded-For", "203.0.113.7")]
    [InlineData("Forwarded", "for=203.0.113.7")]
    [InlineData("X-Real-IP", "203.0.113.7")]
    [InlineData("x-real-ip", "203.0.113.7")]
    [InlineData("X-Forwarded-Proto", "https")]
    [InlineData("X-Forwarded-Host", "app.example.com")]
    public async Task A_request_a_local_proxy_passed_on_is_refused(string header, string value)
    {
        Assert.False(await AccessChecks.LocalRequestsOnly(RequestFrom(IPAddress.Loopback, header, value)));
    }

    // An app behind a proxy reads the scheme and host with ASP.NET Core's forwarded headers, which take
    // the X-Forwarded- headers off the request and leave X-Original- ones in their place.
    [Theory]
    [InlineData("X-Forwarded-Proto", "https")]
    [InlineData("X-Forwarded-Host", "app.example.com")]
    public async Task A_request_a_local_proxy_passed_on_is_refused_once_the_forwarded_headers_are_read(string header, string value)
    {
        var options = new ForwardedHeadersOptions { ForwardedHeaders = ForwardedHeaders.XForwardedHost | ForwardedHeaders.XForwardedProto };
        options.KnownIPNetworks.Clear();
        options.KnownProxies.Clear();
        bool? allowed = null;
        var forwarded = new ForwardedHeadersMiddleware(
            async context => allowed = await AccessChecks.LocalRequestsOnly(context), NullLoggerFactory.Instance, Options.Create(options));

        await forwarded.Invoke(RequestFrom(IPAddress.Loopback, header, value));

        Assert.False(allowed);
    }
}
