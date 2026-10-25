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

    /// <summary>How many sign-up codes one address is sent in a window: 3 per hour. A code has six
    /// digits and every send brings a fresh one with its own tries, so this is also what bounds
    /// guessing; loosen it only knowing that.</summary>
    public SendLimitOptions CodeSendLimit { get; set; } = new() { MaxSends = 3, WindowMinutes = 60 };

    /// <summary>Asks the authenticator for its WebAuthn PRF output at registration and sign-in, for
    /// an app that opens a key it keeps on the device with it. The salt is fixed per app, derived
    /// from <see cref="RelyingPartyId"/>. The output stays in the browser: authstack-ui hands it to
    /// the app and never sends it here.</summary>
    public bool EnablePrf { get; set; }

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
