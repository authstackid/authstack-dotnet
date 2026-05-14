namespace Codesense.AuthStack.Models;

/// <summary>Request model for the /refresh endpoint.</summary>
public record RefreshRequest(string? RefreshToken = null);

/// <summary>Request model for the /logout endpoint.</summary>
public record LogoutRequest(string? RefreshToken = null);
