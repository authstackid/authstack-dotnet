namespace AuthStackId.AuthStack.Email;

/// <summary>The send times of the two sign-in emails, one instance for the app. They are kept apart
/// since each email has its own template, which the app can replace, so each takes its own time to
/// build.</summary>
internal sealed class EmailSendTimes
{
    /// <summary>The sign-in link, sent by <c>POST /magic-link/send</c>.</summary>
    public EmailSendTime MagicLink { get; } = new();

    /// <summary>The passkey sign-up code, sent by <c>POST /passkey/register/code</c>.</summary>
    public EmailSendTime PasskeyCode { get; } = new();
}
