using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Providers.GitHub;

public class GitHubOAuthProvider(IHttpClientFactory http, IOptions<AuthStackOptions> options, ILogger<GitHubOAuthProvider>? logger = null) : IAuthStackOAuthProvider
{
    private readonly ProviderEntry _entry = options.Value.Providers["github"];
    private readonly ILogger<GitHubOAuthProvider>? _logger = logger;

    public string Name => "github";

    public string BuildAuthorizationUrl(string redirectUri, string state, string? oidcNonce = null, string? codeChallenge = null)
    {
        var pairs = new List<KeyValuePair<string, string?>>
        {
            KeyValuePair.Create<string, string?>("client_id",    _entry.ClientId),
            KeyValuePair.Create<string, string?>("redirect_uri", redirectUri),
            KeyValuePair.Create<string, string?>("scope",        "user:email"),
            KeyValuePair.Create<string, string?>("state",        state)
        };
        if (codeChallenge is not null)
        {
            pairs.Add(KeyValuePair.Create<string, string?>("code_challenge",        codeChallenge));
            pairs.Add(KeyValuePair.Create<string, string?>("code_challenge_method", "S256"));
        }
        return "https://github.com/login/oauth/authorize" + QueryString.Create(pairs);
    }

    public async Task<AuthStackUserInfo> ExchangeCodeAsync(string code, string redirectUri, string? oidcNonce = null, string? codeVerifier = null)
    {
        var client = http.CreateClient();

        var formParams = new List<KeyValuePair<string, string>>
        {
            KeyValuePair.Create("client_id",     _entry.ClientId),
            KeyValuePair.Create("client_secret", _entry.ClientSecret),
            KeyValuePair.Create("code",          code),
            KeyValuePair.Create("redirect_uri",  redirectUri)
        };
        if (codeVerifier is not null)
            formParams.Add(KeyValuePair.Create("code_verifier", codeVerifier));

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, "https://github.com/login/oauth/access_token");
        tokenRequest.Headers.Accept.ParseAdd("application/json");
        tokenRequest.Content = new FormUrlEncodedContent(formParams);

        var tokenResponse = await client.SendAsync(tokenRequest);
        tokenResponse.EnsureSuccessStatusCode();
        var tokenJson = await tokenResponse.Content.ReadFromJsonAsync<JsonElement>();

        // GitHub returns 200 OK even on failure; check for error before reading access_token.
        if (tokenJson.TryGetProperty("error", out var errorCode))
        {
            var desc = tokenJson.TryGetProperty("error_description", out var d) ? d.GetString() : null;
            throw new InvalidOperationException(
                $"GitHub OAuth error: {errorCode.GetString()}" + (desc is not null ? $" — {desc}" : string.Empty));
        }

        var accessToken = tokenJson.GetProperty("access_token").GetString()
            ?? throw new InvalidOperationException("GitHub token response missing access_token.");

        using var profileRequest = new HttpRequestMessage(HttpMethod.Get, "https://api.github.com/user");
        profileRequest.Headers.Authorization = new("token", accessToken);
        profileRequest.Headers.UserAgent.ParseAdd("AuthStackId.AuthStack/1.0");

        var profileResponse = await client.SendAsync(profileRequest);
        if (!profileResponse.IsSuccessStatusCode)
        {
            var body = await profileResponse.Content.ReadAsStringAsync();
            throw new HttpRequestException(
                $"GitHub profile fetch failed ({(int)profileResponse.StatusCode}): {body}",
                inner: null,
                statusCode: profileResponse.StatusCode);
        }
        var profile = await profileResponse.Content.ReadFromJsonAsync<JsonElement>();

        var name = profile.TryGetProperty("name", out var n) && n.ValueKind != JsonValueKind.Null
            ? n.GetString() ?? string.Empty
            : profile.GetProperty("login").GetString() ?? string.Empty;

        string? email = null;
        if (profile.TryGetProperty("email", out var e) && e.ValueKind != JsonValueKind.Null)
            email = e.GetString();

        if (string.IsNullOrEmpty(email))
        {
            using var emailsRequest = new HttpRequestMessage(HttpMethod.Get, "https://api.github.com/user/emails");
            emailsRequest.Headers.Authorization = new("token", accessToken);
            emailsRequest.Headers.UserAgent.ParseAdd("AuthStackId.AuthStack/1.0");

            var emailsResponse = await client.SendAsync(emailsRequest);
            if (!emailsResponse.IsSuccessStatusCode)
            {
                var body = await emailsResponse.Content.ReadAsStringAsync();
                throw new HttpRequestException(
                    $"GitHub emails fetch failed ({(int)emailsResponse.StatusCode}): {body}",
                    inner: null,
                    statusCode: emailsResponse.StatusCode);
            }
            var emailsJson = await emailsResponse.Content.ReadFromJsonAsync<JsonElement>();

            email = emailsJson.EnumerateArray()
                .Where(entry =>
                    entry.TryGetProperty("primary",  out var p) && p.GetBoolean() &&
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
    /// Note: The token stored in AuthStackId.AuthStack is an internal refresh token, not GitHub's access token.
    /// To fully support provider-side revocation, store GitHub's access token separately
    /// and implement custom revocation via IAuthStackHooks.OnSignedOutAsync.
    /// </summary>
    public Task RevokeTokenAsync(string refreshToken)
    {
        _logger?.LogInformation(
            "GitHub token revocation called. Provider-side revocation requires storing GitHub's access token separately.");
        return Task.CompletedTask;
    }
}
