using System.Net.Http.Json;
using System.Text.Json;
using Codesense.AuthStack.Configuration;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Codesense.AuthStack.Providers.GitHub;

public class GitHubOAuthProvider(IHttpClientFactory http, IOptions<AuthStackOptions> options, ILogger<GitHubOAuthProvider>? logger = null) : IAuthStackOAuthProvider
{
    private readonly ProviderEntry _entry = options.Value.Providers
        .First(p => p.Id.Equals("github", StringComparison.OrdinalIgnoreCase));
    private readonly ILogger<GitHubOAuthProvider>? _logger = logger;

    public string Name => "github";

    public string BuildAuthorizationUrl(string redirectUri, string state, string? oidcNonce = null)
    {
        var query = QueryString.Create(
        [
            KeyValuePair.Create<string, string?>("client_id", _entry.ClientId),
            KeyValuePair.Create<string, string?>("redirect_uri", redirectUri),
            KeyValuePair.Create<string, string?>("scope", "user:email"),
            KeyValuePair.Create<string, string?>("state", state)
        ]);
        return "https://github.com/login/oauth/authorize" + query;
    }

    public async Task<AuthStackUserInfo> ExchangeCodeAsync(string code, string redirectUri, string? oidcNonce = null)
    {
        var client = http.CreateClient();

        using var tokenRequest = new HttpRequestMessage(
            HttpMethod.Post, "https://github.com/login/oauth/access_token");
        tokenRequest.Headers.Accept.ParseAdd("application/json");
        tokenRequest.Content = new FormUrlEncodedContent(
        [
            KeyValuePair.Create("client_id", _entry.ClientId),
            KeyValuePair.Create("client_secret", _entry.ClientSecret),
            KeyValuePair.Create("code", code),
            KeyValuePair.Create("redirect_uri", redirectUri)
        ]);

        var tokenResponse = await client.SendAsync(tokenRequest);
        tokenResponse.EnsureSuccessStatusCode();
        var tokenJson = await tokenResponse.Content.ReadFromJsonAsync<JsonElement>();
        var accessToken = tokenJson.GetProperty("access_token").GetString()
            ?? throw new InvalidOperationException("GitHub token response missing access_token.");

        using var profileRequest = new HttpRequestMessage(HttpMethod.Get, "https://api.github.com/user");
        profileRequest.Headers.Authorization = new("token", accessToken);
        profileRequest.Headers.UserAgent.ParseAdd("Codesense.AuthStack/1.0");

        var profileResponse = await client.SendAsync(profileRequest);
        profileResponse.EnsureSuccessStatusCode();
        var profile = await profileResponse.Content.ReadFromJsonAsync<JsonElement>();

        var name = profile.TryGetProperty("name", out var n) && n.ValueKind != JsonValueKind.Null
            ? n.GetString() ?? string.Empty
            : profile.GetProperty("login").GetString() ?? string.Empty;

        string? email = null;
        if (profile.TryGetProperty("email", out var e) && e.ValueKind != JsonValueKind.Null)
            email = e.GetString();

        if (string.IsNullOrEmpty(email))
        {
            using var emailsRequest = new HttpRequestMessage(
                HttpMethod.Get, "https://api.github.com/user/emails");
            emailsRequest.Headers.Authorization = new("token", accessToken);
            emailsRequest.Headers.UserAgent.ParseAdd("Codesense.AuthStack/1.0");

            var emailsResponse = await client.SendAsync(emailsRequest);
            emailsResponse.EnsureSuccessStatusCode();
            var emailsJson = await emailsResponse.Content.ReadFromJsonAsync<JsonElement>();

            email = emailsJson.EnumerateArray()
                .Where(entry =>
                    entry.TryGetProperty("primary", out var p) && p.GetBoolean() &&
                    entry.TryGetProperty("verified", out var v) && v.GetBoolean())
                .Select(entry => entry.GetProperty("email").GetString())
                .FirstOrDefault();
        }

        if (string.IsNullOrEmpty(email))
            throw new InvalidOperationException(
                "Could not retrieve a verified email from GitHub. " +
                "Please set a public primary email in your GitHub account settings.");

        if (email.Contains("noreply.github.com", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(
                "GitHub noreply email addresses are not accepted. " +
                "Please set a public primary email in your GitHub account settings.");

        return new AuthStackUserInfo(email, name);
    }

    /// <summary>
    /// Attempts to revoke a token with GitHub.
    /// Note: The token stored in Codesense.AuthStack is an internal refresh token, not GitHub's access token.
    /// To fully support provider-side revocation, consuming applications should store and manage
    /// GitHub's access tokens separately, or implement custom revocation via IAuthStackHooks.OnSignedOutAsync.
    /// </summary>
    public async Task RevokeTokenAsync(string refreshToken)
    {
        _logger?.LogInformation("GitHub token revocation called for refresh token. " +
            "Provider-side revocation requires access to GitHub's access token. " +
            "Ensure your application stores GitHub tokens separately if provider-side revocation is required.");
        
        // Token revocation at provider level would require storing GitHub's access token,
        // which the current architecture doesn't do. The consuming app should handle this via IAuthStackHooks.
        await Task.CompletedTask;
    }
}
