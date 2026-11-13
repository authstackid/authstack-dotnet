using AuthStackId.AuthStack.Email;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>Records every send instead of touching a real transport — swapped in for the
/// SMTP/SES sender AddAuthStack registers by default when magic-link is configured in tests.</summary>
public class TestEmailSender : IEmailSender
{
    public List<EmailMessage> Sent { get; } = [];

    /// <summary>How long each send takes, as a real transport's would. None by default.</summary>
    public TimeSpan Delay { get; set; } = TimeSpan.Zero;

    public async Task SendAsync(EmailMessage message, CancellationToken ct = default)
    {
        if (Delay > TimeSpan.Zero)
            await Task.Delay(Delay, ct);
        Sent.Add(message);
    }
}
