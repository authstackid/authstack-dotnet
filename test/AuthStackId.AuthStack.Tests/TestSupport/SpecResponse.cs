namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>A response an operation lists.</summary>
/// <param name="SchemaPointer">The JSON Pointer to its <c>application/json</c> body schema, or null
/// when it lists no body.</param>
/// <param name="ListsLicenseHeader">It lists the <c>X-AuthStack</c> header, which the contract
/// makes required wherever it is listed.</param>
public sealed record SpecResponse(string Status, string? SchemaPointer, bool ListsLicenseHeader = false);
