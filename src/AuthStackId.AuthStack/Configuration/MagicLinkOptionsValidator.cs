using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>Refuses a magic-link configuration the send limit could not work with, at startup
/// rather than at the first send.</summary>
internal sealed class MagicLinkOptionsValidator : IValidateOptions<MagicLinkOptions>
{
    public ValidateOptionsResult Validate(string? name, MagicLinkOptions options)
    {
        if (!options.IsConfigured)
            return ValidateOptionsResult.Success;

        var errors = new List<string>();
        options.SendLimit.AddErrors("magic-link SendLimit", errors);

        return errors.Count > 0
            ? ValidateOptionsResult.Fail(errors)
            : ValidateOptionsResult.Success;
    }
}
