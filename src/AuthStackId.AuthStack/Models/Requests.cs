namespace AuthStackId.AuthStack.Models;

/// <summary>Request model for the /register endpoint.</summary>
public record RegisterRequest(string State, string Name);

/// <summary>Request model for the /magic-link/request endpoint.</summary>
public record MagicLinkRequestBody(string Email);
