namespace AuthStackId.AuthStack.Email;

/// <summary>Built-in magic-link email template. Registered automatically; override by registering
/// a custom IMagicLinkEmailTemplate in DI or calling UseMagicLinkTemplate() on AuthStackBuilder.</summary>
internal class DefaultMagicLinkEmailTemplate : IMagicLinkEmailTemplate
{
    public Task<MagicLinkEmailContent> BuildAsync(MagicLinkTemplateContext ctx) =>
        Task.FromResult(new MagicLinkEmailContent
        {
            Subject = "Your sign-in link",
            Html    = BuildHtml(ctx),
        });

    private static string BuildHtml(MagicLinkTemplateContext ctx) => $"""
        <!DOCTYPE html>
        <html lang="en">
        <head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
        <body style="font-family:sans-serif;color:#111;max-width:480px;margin:40px auto;padding:0 16px">
          <p>Hello,</p>
          <p>Click the button below to sign in. This link expires in <strong>{ctx.ExpiryMinutes} minutes</strong> and can only be used once.</p>
          <p style="margin:32px 0">
            <a href="{ctx.Link}"
               style="background:#0070f3;color:#fff;text-decoration:none;padding:12px 24px;border-radius:6px;font-weight:600;display:inline-block">
              Sign in
            </a>
          </p>
          <p style="color:#666;font-size:14px">Or copy this link into your browser:<br>
            <a href="{ctx.Link}" style="color:#0070f3;word-break:break-all">{ctx.Link}</a>
          </p>
          <hr style="border:none;border-top:1px solid #eee;margin:32px 0">
          <p style="color:#999;font-size:12px">If you didn't request this link, you can safely ignore this email.</p>
        </body>
        </html>
        """;
}
