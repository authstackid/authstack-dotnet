namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>A response an operation lists.</summary>
/// <param name="SchemaPointer">The JSON Pointer to its <c>application/json</c> body schema, or null
/// when it lists no body.</param>
public sealed record SpecResponse(string Status, string? SchemaPointer);
