using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>Refuses a magic-link configuration that could not send, at startup rather than at the
/// first send: a send limit below one, or implicit SSL on the built-in SMTP sender.</summary>
internal sealed class MagicLinkOptionsValidator : IValidateOptions<MagicLinkOptions>
{
    public ValidateOptionsResult Validate(string? name, MagicLinkOptions options)
    {
        if (!options.IsConfigured)
            return ValidateOptionsResult.Success;

        var errors = new List<string>();
        options.SendLimit.AddErrors("magic-link SendLimit", errors);

        // System.Net.Mail only upgrades a plain connection (STARTTLS), so the built-in sender can't
        // connect to a port that expects TLS from the first byte. Checked whichever IEmailSender the
        // app registers last, as AddAuthStack checks Host.
        var sender = options.Sender;
        if (sender.UseSsl && sender.Type.Equals("smtp", StringComparison.OrdinalIgnoreCase))
            errors.Add(
                "AuthStack magic-link Sender UseSsl (implicit SSL, port 465) is not supported by the " +
                "built-in SMTP sender. For port 587, set UseStartTls alone. For port 465, register an " +
                "IEmailSender of your own, such as one built on MailKit, and set UseSsl to false.");

        return errors.Count > 0
            ? ValidateOptionsResult.Fail(errors)
            : ValidateOptionsResult.Success;
    }
}
