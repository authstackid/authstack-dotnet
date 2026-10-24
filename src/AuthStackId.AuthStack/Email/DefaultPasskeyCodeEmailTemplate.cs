namespace AuthStackId.AuthStack.Email;

/// <summary>Built-in passkey code email. Registered automatically; override by registering a custom
/// IPasskeyCodeEmailTemplate in DI.</summary>
internal class DefaultPasskeyCodeEmailTemplate : IPasskeyCodeEmailTemplate
{
    public Task<MagicLinkEmailContent> BuildAsync(PasskeyCodeTemplateContext ctx) =>
        Task.FromResult(new MagicLinkEmailContent
        {
            Subject = $"Your code is {ctx.Code}",
            Html    = BuildHtml(ctx),
            Text    = $"Your code is {ctx.Code}. It expires in {ctx.ExpiryMinutes} minutes and can only be used once.\n\n" +
                      "If you didn't ask for this code, you can safely ignore this email.",
        });

    private static string BuildHtml(PasskeyCodeTemplateContext ctx) => $"""
        <!DOCTYPE html>
        <html lang="en">
        <head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
        <body style="font-family:sans-serif;color:#111;max-width:480px;margin:40px auto;padding:0 16px">
          <p>Hello,</p>
          <p>Enter this code to create your passkey. It expires in <strong>{ctx.ExpiryMinutes} minutes</strong> and can only be used once.</p>
          <p style="margin:32px 0;font-size:32px;font-weight:700;letter-spacing:8px">{ctx.Code}</p>
          <hr style="border:none;border-top:1px solid #eee;margin:32px 0">
          <p style="color:#999;font-size:12px">If you didn't ask for this code, you can safely ignore this email.</p>
        </body>
        </html>
        """;
}
