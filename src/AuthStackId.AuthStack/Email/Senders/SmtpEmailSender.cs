using System.Net;
using System.Net.Mail;
using AuthStackId.AuthStack.Configuration;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Email.Senders;

/// <summary>Built-in SMTP sender using BCL System.Net.Mail — no external dependencies.
/// Supports STARTTLS (port 587, UseStartTls: true). Implicit SSL (port 465, UseSsl: true)
/// is not supported; register a custom IEmailSender using MailKit for that scenario.</summary>
#pragma warning disable SYSLIB0006 // SmtpClient is obsolete but remains the only zero-dep option
internal sealed class SmtpEmailSender : IEmailSender, IDisposable
{
    private readonly SmtpClient _client;

    public SmtpEmailSender(IOptions<MagicLinkOptions> options)
    {
        var s = options.Value.Sender;

        if (s.UseStartTls && s.UseSsl)
            throw new InvalidOperationException(
                "Magic-link SMTP: UseStartTls and UseSsl are mutually exclusive. " +
                "Use UseStartTls: true for port 587, or UseSsl: true for port 465.");

        if (s.UseSsl)
            throw new NotSupportedException(
                "Magic-link SMTP: implicit SSL (UseSsl / port 465) is not supported by the built-in sender. " +
                "Register a custom IEmailSender using MailKit or another library that supports SslOnConnect.");

        if (string.IsNullOrWhiteSpace(s.Host))
            throw new InvalidOperationException(
                "Magic-link SMTP sender requires AuthStack:Providers:magic-link:Sender:Host.");

        _client = new SmtpClient(s.Host)
        {
            Port       = s.Port,
            EnableSsl  = s.UseStartTls,
            Credentials = string.IsNullOrEmpty(s.Username)
                ? null
                : new NetworkCredential(s.Username, s.Password),
        };
    }

    public async Task SendAsync(EmailMessage message, CancellationToken ct = default)
    {
        var text = message.Text ?? HtmlHelper.StripTags(message.Html);

        // multipart/alternative: mail clients prefer HTML; plain-text is the fallback.
        // MailMessage body is plain text; the HTML part is an AlternateView.
        var mail = new MailMessage(message.From, message.To, message.Subject, text)
        {
            IsBodyHtml = false,
        };
        mail.AlternateViews.Add(
            AlternateView.CreateAlternateViewFromString(message.Html, null, "text/html"));

        await _client.SendMailAsync(mail, ct);
    }

    public void Dispose() => _client.Dispose();
}
#pragma warning restore SYSLIB0006
