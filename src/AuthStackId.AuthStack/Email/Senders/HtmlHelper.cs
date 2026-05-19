using System.Net;
using System.Text.RegularExpressions;

namespace AuthStackId.AuthStack.Email.Senders;

internal static partial class HtmlHelper
{
    // Collapses all HTML tags and decodes entities to produce a readable plain-text fallback.
    // Used when EmailMessage.Text is null — avoids sending HTML-only emails which some clients render poorly.
    internal static string StripTags(string html)
    {
        var text = TagPattern().Replace(html, " ");
        text = WhitespacePattern().Replace(text, " ");
        return WebUtility.HtmlDecode(text).Trim();
    }

    [GeneratedRegex(@"<[^>]+>")]
    private static partial Regex TagPattern();

    [GeneratedRegex(@"\s{2,}")]
    private static partial Regex WhitespacePattern();
}
