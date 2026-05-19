namespace AuthStackId.AuthStack.Email;

/// <summary>Rendered email ready for delivery. Scoped to AuthStack's own internal flows — not a general-purpose email utility.</summary>
public sealed class EmailMessage
{
    public required string  To      { get; init; }
    public required string  From    { get; init; }
    public required string  Subject { get; init; }
    public required string  Html    { get; init; }
    // When null, the sender strips HTML tags to produce a plain-text fallback automatically.
    public          string? Text    { get; init; }
}
