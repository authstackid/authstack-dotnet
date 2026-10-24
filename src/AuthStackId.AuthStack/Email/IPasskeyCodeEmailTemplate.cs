namespace AuthStackId.AuthStack.Email;

/// <summary>Builds the email that carries the 6-digit code proving an address at passkey sign-up.
/// Register your own in DI to replace the built-in one.</summary>
public interface IPasskeyCodeEmailTemplate
{
    Task<MagicLinkEmailContent> BuildAsync(PasskeyCodeTemplateContext ctx);
}

public sealed class PasskeyCodeTemplateContext
{
    public required string Code             { get; init; }
    public required int    ExpiryMinutes    { get; init; }
    public required string RecipientAddress { get; init; }
}
