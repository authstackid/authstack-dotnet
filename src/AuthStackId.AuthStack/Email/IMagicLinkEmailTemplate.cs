namespace AuthStackId.AuthStack.Email;

public interface IMagicLinkEmailTemplate
{
    Task<MagicLinkEmailContent> BuildAsync(MagicLinkTemplateContext ctx);
}

public sealed class MagicLinkTemplateContext
{
    public required string Link             { get; init; }
    public required int    ExpiryMinutes    { get; init; }
    public required string RecipientAddress { get; init; }
}

public sealed class MagicLinkEmailContent
{
    public required string  Subject { get; init; }
    public required string  Html    { get; init; }
    // When null, the sender strips HTML tags to produce a plain-text fallback automatically.
    public          string? Text    { get; init; }
}
