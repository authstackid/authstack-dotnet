using Amazon;
using Amazon.SimpleEmailV2;
using Amazon.SimpleEmailV2.Model;
using AuthStackId.AuthStack.Configuration;
using Microsoft.Extensions.Options;

namespace AuthStackId.AuthStack.Email.Senders;

/// <summary>Built-in SES v2 sender. Credentials are not read from config — the standard AWS
/// credential chain (IAM role, environment variables, ~/.aws/credentials, EC2 instance metadata)
/// is used automatically by the SDK. The app is responsible for making credentials available.</summary>
internal sealed class SesEmailSender : IEmailSender, IDisposable
{
    private readonly AmazonSimpleEmailServiceV2Client _client;

    public SesEmailSender(IOptions<MagicLinkOptions> options)
    {
        var region = options.Value.Sender.Region;
        if (string.IsNullOrWhiteSpace(region))
            throw new InvalidOperationException(
                "Magic-link SES sender requires AuthStack:Providers:magic-link:Sender:Region.");

        // AmazonSimpleEmailServiceV2Client picks up credentials from the standard AWS credential
        // chain automatically — no keys are read from appsettings.
        _client = new AmazonSimpleEmailServiceV2Client(RegionEndpoint.GetBySystemName(region));
    }

    public async Task SendAsync(EmailMessage message, CancellationToken ct = default)
    {
        var text = message.Text ?? HtmlHelper.StripTags(message.Html);

        await _client.SendEmailAsync(new SendEmailRequest
        {
            FromEmailAddress = message.From,
            Destination      = new Destination { ToAddresses = [message.To] },
            Content          = new EmailContent
            {
                Simple = new Message
                {
                    Subject = new Content { Data = message.Subject },
                    Body    = new Body
                    {
                        Html = new Content { Data = message.Html },
                        Text = new Content { Data = text },
                    },
                },
            },
        }, ct);
    }

    public void Dispose() => _client.Dispose();
}
