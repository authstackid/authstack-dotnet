using AuthStackId.AuthStack.Email;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>Records every send instead of touching a real transport — swapped in for the
/// SMTP/SES sender AddAuthStack registers by default when magic-link is configured in tests.</summary>
public class TestEmailSender : IEmailSender
{
    public List<EmailMessage> Sent { get; } = [];

    public Task SendAsync(EmailMessage message, CancellationToken ct = default)
    {
        Sent.Add(message);
        return Task.CompletedTask;
    }
}
