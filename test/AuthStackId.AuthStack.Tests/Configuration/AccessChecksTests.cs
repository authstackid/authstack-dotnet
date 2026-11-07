using System.Net;
using AuthStackId.AuthStack.Configuration;
using Microsoft.AspNetCore.Http;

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
}
