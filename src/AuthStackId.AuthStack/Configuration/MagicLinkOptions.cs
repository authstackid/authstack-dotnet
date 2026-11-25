namespace AuthStackId.AuthStack.Configuration;

public class MagicLinkOptions
{
    public int    TokenTtlMinutes { get; set; } = 15;
    public string FromAddress     { get; set; } = string.Empty;

    /// <summary>How many sign-in links one address is sent in a window: 3 per 10 minutes. A link
    /// token cannot be guessed, so this only stops an address being flooded with email.</summary>
    public SendLimitOptions SendLimit { get; set; } = new() { MaxSends = 3, WindowMinutes = 10 };

    public SenderOptions Sender   { get; set; } = new();

    public bool IsConfigured => !string.IsNullOrWhiteSpace(FromAddress);
}

public class SenderOptions
{
    // "smtp" or "ses"
    public string Type { get; set; } = "smtp";

    // SMTP fields — used when Type is "smtp"
    public string? Host        { get; set; }
    public int     Port        { get; set; } = 587;
    // UseStartTls — standard for port 587 (STARTTLS upgrade after plain connect).
    // UseSsl      — implicit SSL for port 465; the built-in SmtpEmailSender can't do it, so with
    //               Type "smtp" the app doesn't start (MagicLinkOptionsValidator).
    public bool    UseStartTls { get; set; }
    public bool    UseSsl      { get; set; }
    public string? Username    { get; set; }
    public string? Password    { get; set; }

    // SES fields — used when Type is "ses"
    // Credentials are not read here — the AWS credential chain (IAM role, env vars, etc.)
    // is used automatically by the SDK. The app is responsible for making credentials available.
    public string? Region { get; set; }
}
