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

    /// <summary>The origins (scheme://host[:port]) the ceremonies may run on. Empty takes the frontend
    /// of every site in AuthStackOptions.Sites, or for an app on one site AuthStackOptions.FrontendUrl,
    /// or BackendUrl when that is empty too.</summary>
    public List<string> Origins { get; set; } = [];

    /// <summary>How long a register or sign-in challenge stays valid.</summary>
    public int ChallengeTtlMinutes { get; set; } = 5;

    /// <summary>Asks the authenticator for its WebAuthn PRF output at registration and sign-in, for
    /// an app that opens a key it keeps on the device with it. The salt is fixed per app, derived
    /// from <see cref="RelyingPartyId"/>. The output stays in the browser: authstack-ui hands it to
    /// the app and never sends it here.</summary>
    public bool EnablePrf { get; set; }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(RelyingPartyId);

    /// <summary>The origins in effect: <see cref="Origins"/>, or each site's frontend origin (its
    /// backend's when it has no frontend) when none are listed. Each is written as the browser reports
    /// it in a ceremony, the host in its ASCII form: a page on <c>bücher.example</c> reports
    /// <c>xn--bcher-kva.example</c>.</summary>
    public IReadOnlySet<string> ResolveOrigins(AuthStackOptions options)
    {
        var urls = Origins.Count > 0
            ? Origins
            : AuthStackSite.All(options).Select(site => site.FrontendBase);

        return urls
            .Select(AuthStackSite.OriginOf)
            .OfType<string>()
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }
}
