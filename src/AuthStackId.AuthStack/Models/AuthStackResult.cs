namespace AuthStackId.AuthStack.Models;

/// <summary>Return value from <see cref="Hooks.IAuthStackHooks.OnSignedInAsync"/>.
/// Use <see cref="Redirect"/> to send the user to a path or a URL on your app after sign-in,
/// or <see cref="Default"/> to fall back to the component's own redirect attribute.</summary>
public class AuthStackResult
{
    /// <summary>When set, authstack-ui follows this URL instead of the component's default redirect.</summary>
    public string? RedirectUrl { get; private set; }

    /// <summary>Use the component's configured redirect — no override from the hook.</summary>
    public static AuthStackResult Default() => new();

    /// <summary>Navigate to <paramref name="url"/> after sign-in completes. It must be a path on the app
    /// (<c>/onboarding</c>) or a URL on the origin of the site the sign-in is on (<c>FrontendUrl</c>, or for
    /// an app on several sites, that site's); any other destination is dropped with a warning in the log,
    /// and the person lands where the frontend's <c>redirects.signedIn</c> sends them.</summary>
    public static AuthStackResult Redirect(string url) => new() { RedirectUrl = url };
}
