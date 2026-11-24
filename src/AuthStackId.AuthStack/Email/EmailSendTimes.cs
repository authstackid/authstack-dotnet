namespace AuthStackId.AuthStack.Email;

/// <summary>The send time of the sign-in email, one instance for the app, which a locked address waits
/// instead of getting one.</summary>
internal sealed class EmailSendTimes
{
    /// <summary>The sign-in link, sent by <c>POST /magic-link/send</c>.</summary>
    public EmailSendTime MagicLink { get; } = new();
}
