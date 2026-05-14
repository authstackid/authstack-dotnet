using Codesense.AuthStack.Models;

namespace Codesense.AuthStack.Services;

public record StateTokenPayload(string Provider, string? ExtState);

public interface IAuthService
{
    /// <summary>Creates a short-lived signed JWT encoding the OAuth provider name.
    /// Optionally embeds an extension state token for the ext-connect flow.</summary>
    string CreateStateToken(string provider, string? extState = null);

    /// <summary>Validates the state JWT and returns the embedded provider and optional extState.
    /// Throws <see cref="InvalidOperationException"/> if the token is invalid or expired.</summary>
    StateTokenPayload ValidateStateToken(string state);

    /// <summary>Issues a short-lived access token JWT for the given AuthStackIdentity.</summary>
    string IssueAccessToken(AuthStackIdentity AuthStackIdentity);

    /// <summary>Creates a cryptographically random opaque refresh token string.</summary>
    string CreateRefreshToken();
}
