namespace AuthStackId.AuthStack.Configuration;

/// <summary>Bound from <c>AuthStack:Providers:passkey</c>. The passkey routes are mapped only when
/// <see cref="RelyingPartyId"/> is set.</summary>
public class PasskeyOptions
{
    /// <summary>The domain every passkey is bound to: the page's host, or a parent of it
    /// ("example.com" serves app.example.com too). A passkey made for one RP ID never works on
    /// another, so changing this later strands every passkey already registered.</summary>
    public string RelyingPartyId { get; set; } = string.Empty;

    /// <summary>The name the browser shows in its passkey prompt.</summary>
    public string RelyingPartyName { get; set; } = string.Empty;

    /// <summary>The origins (scheme://host[:port]) the ceremonies may run on. Empty takes
    /// AuthStackOptions.FrontendUrl, or BackendUrl when that is empty too.</summary>
    public List<string> Origins { get; set; } = [];

    /// <summary>How long a register or sign-in challenge stays valid.</summary>
    public int ChallengeTtlMinutes { get; set; } = 5;

    public bool IsConfigured => !string.IsNullOrWhiteSpace(RelyingPartyId);

    /// <summary>The origins in effect: <see cref="Origins"/>, or the frontend's or backend's
    /// origin when none are listed.</summary>
    public IReadOnlySet<string> ResolveOrigins(AuthStackOptions options)
    {
        var urls = Origins.Count > 0
            ? Origins
            : [string.IsNullOrWhiteSpace(options.FrontendUrl) ? options.BackendUrl : options.FrontendUrl];

        return urls
            .Where(u => Uri.TryCreate(u, UriKind.Absolute, out _))
            .Select(u => new Uri(u).GetLeftPart(UriPartial.Authority))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }
}
