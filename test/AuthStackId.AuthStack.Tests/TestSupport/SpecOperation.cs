namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>One operation of the spec: a method on a path as the spec writes it.</summary>
/// <param name="Planned">Marked <c>x-status: planned</c>: described, and served by no backend yet.</param>
/// <param name="Responses">The responses it lists, by status code (or <c>default</c>).</param>
public sealed record SpecOperation(
    string Method, string Path, bool Planned, IReadOnlyDictionary<string, SpecResponse> Responses);
