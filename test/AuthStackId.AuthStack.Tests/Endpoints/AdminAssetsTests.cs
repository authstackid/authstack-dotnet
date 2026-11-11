using System.Reflection;

namespace AuthStackId.AuthStack.Tests.Endpoints;

/// <summary>Checks the frozen copy of authstack-ui's dist/admin embedded in this package: the copy
/// script ran, the manifest resource names AdminEndpoints looks up by are the ones it actually
/// produces, and every referenced file landed. Doesn't rebuild or reach into the sibling
/// authstack-ui repo — same reasoning as the vendored-package rule: CI and prod serve this copy,
/// not the sibling, so what's committed here is what must be right.</summary>
public class AdminAssetsTests
{
    private static readonly Assembly Assembly = typeof(Extensions.AuthStackBuilder).Assembly;

    private static Stream RequireResource(string logicalName)
    {
        var stream = Assembly.GetManifestResourceStream(logicalName);
        Assert.True(stream is not null, $"Missing embedded resource '{logicalName}'. Run `npm run build:admin` in authstack-ui and commit the refreshed Admin/wwwroot.");
        return stream!;
    }

    [Theory]
    [InlineData("authstack-admin/index.html")]
    [InlineData("authstack-admin/assets/admin.js")]
    [InlineData("authstack-admin/assets/admin.css")]
    [InlineData("authstack-admin/assets/relayout.css")]
    [InlineData("authstack-admin/assets/authstack-favicon.ico")]
    [InlineData("authstack-admin/version.txt")]
    public void EmbeddedResource_Exists_AndIsNotEmpty(string logicalName)
    {
        using var stream = RequireResource(logicalName);
        Assert.True(stream.Length > 0, $"Embedded resource '{logicalName}' is empty.");
    }

    [Fact]
    public void IndexHtml_ReferencesTheAssetsItNeeds()
    {
        using var stream = RequireResource("authstack-admin/index.html");
        using var reader = new StreamReader(stream);
        var html = reader.ReadToEnd();

        Assert.Contains("<admin-app", html);
        // All three filled in per-request by AdminEndpoints.ServePage.
        Assert.Contains("%ADMIN_BASE%", html);
        Assert.Contains("%ADMIN_VERSION%", html);
        Assert.Contains("assets/%ADMIN_VERSION%/admin.js", html);
        Assert.Contains("assets/%ADMIN_VERSION%/admin.css", html);
        Assert.Contains("assets/%ADMIN_VERSION%/relayout.css", html);
        // The unescaped form, for <admin-app>'s version attribute rather than a URL — see
        // AdminEndpointsTests.AdminPage_ReturnsOkWithHtml for why it must not be %ADMIN_VERSION%.
        Assert.Contains("<admin-app version=\"%ADMIN_VERSION_PLAIN%\" frontend-url=\"%ADMIN_FRONTEND_URL%\">", html);
    }

    [Fact]
    public void VersionStamp_IsNotBlank()
    {
        using var stream = RequireResource("authstack-admin/version.txt");
        using var reader = new StreamReader(stream);
        Assert.False(string.IsNullOrWhiteSpace(reader.ReadToEnd()));
    }
}
