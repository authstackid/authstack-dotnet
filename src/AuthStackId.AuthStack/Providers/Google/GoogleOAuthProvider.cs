using System.Net.Http.Json;
using System.Text.Json;
using AuthStackId.AuthStack.Configuration;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Providers.Google;

public class GoogleOAuthProvider(IHttpClientFactory http, IOptions<AuthStackOptions> options, ILogger<GoogleOAuthProvider>? logger = null) : IAuthStackOAuthProvider
{
    private readonly ProviderEntry _entry = options.Value.Providers["google"];
    private readonly ILogger<GoogleOAuthProvider>? _logger = logger;

    public string Name => "google";

    public string BuildAuthorizationUrl(string redirectUri, string state, string? oidcNonce = null)
    {
        var query = QueryString.Create(
        [
            KeyValuePair.Create<string, string?>("client_id", _entry.ClientId),
            KeyValuePair.Create<string, string?>("redirect_uri", redirectUri),
            KeyValuePair.Create<string, string?>("response_type", "code"),
            KeyValuePair.Create<string, string?>("scope", "openid email profile"),
            KeyValuePair.Create<string, string?>("state", state),
            KeyValuePair.Create<string, string?>("access_type", "offline")
        ]);
        return "https://accounts.google.com/o/oauth2/v2/auth" + query;
    }

    public async Task<AuthStackUserInfo> ExchangeCodeAsync(string code, string redirectUri, string? oidcNonce = null)
    {
        var client = http.CreateClient();

        var tokenResponse = await client.PostAsync(
            "https://oauth2.googleapis.com/token",
            new FormUrlEncodedContent(
            [
                KeyValuePair.Create("code", code),
                KeyValuePair.Create("client_id", _entry.ClientId),
                KeyValuePair.Create("client_secret", _entry.ClientSecret),
                KeyValuePair.Create("redirect_uri", redirectUri),
                KeyValuePair.Create("grant_type", "authorization_code")
            ]));

        if (!tokenResponse.IsSuccessStatusCode)
        {
            var body = await tokenResponse.Content.ReadAsStringAsync();
            throw new HttpRequestException(
                $"Google token exchange failed ({(int)tokenResponse.StatusCode}): {body}",
                inner: null,
                statusCode: tokenResponse.StatusCode);
        }
        var tokenJson = await tokenResponse.Content.ReadFromJsonAsync<JsonElement>();
        var accessToken = tokenJson.GetProperty("access_token").GetString()
            ?? throw new InvalidOperationException("Google token response missing access_token.");

        using var profileRequest = new HttpRequestMessage(
            HttpMethod.Get, "https://www.googleapis.com/oauth2/v2/userinfo");
        profileRequest.Headers.Authorization = new("Bearer", accessToken);

        var profileResponse = await client.SendAsync(profileRequest);
        profileResponse.EnsureSuccessStatusCode();
        var profile = await profileResponse.Content.ReadFromJsonAsync<JsonElement>();

        var emailVerified = profile.TryGetProperty("verified_email", out var v) && v.GetBoolean();
        if (!emailVerified)
            throw new InvalidOperationException("Google account email is not verified.");

        var email = profile.GetProperty("email").GetString()
            ?? throw new InvalidOperationException("Google profile missing email.");
        var name = profile.TryGetProperty("name", out var n) ? n.GetString() ?? email : email;

        return new AuthStackUserInfo(email, name);
    }

    /// <summary>
    /// Attempts to revoke a token with Google.
    /// Note: The token stored in AuthStackId.AuthStack is an internal refresh token, not Google's access/refresh token.
    /// To fully support provider-side revocation, consuming applications should store Google's refresh token
    /// separately and implement revocation via IAuthStackHooks.OnSignedOutAsync.
    /// 
    /// See: https://developers.google.com/identity/protocols/oauth2/web-server#offline
    /// </summary>
    public async Task RevokeTokenAsync(string refreshToken)
    {
        _logger?.LogInformation("Google token revocation called for refresh token. " +
            "Provider-side revocation requires access to Google's refresh token. " +
            "Ensure your application stores Google tokens separately if provider-side revocation is required.");
        
        // Token revocation at provider level would require storing Google's refresh token,
        // which the current architecture doesn't do. The consuming app should handle this via IAuthStackHooks.
        await Task.CompletedTask;
    }
}
