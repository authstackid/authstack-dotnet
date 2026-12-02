using Microsoft.Playwright;

namespace AuthStackId.AuthStack.BrowserTests;

/// <summary>SAML sign-in in Chromium against Keycloak: from the app, as a new person and a returning one,
/// with a signed response, a signed assertion and a persistent NameID, from Keycloak's tile, which the
/// callback restarts as a sign-in from the app, and through "Sign in with SSO" to a provider added in the
/// admin area.</summary>
/// <remarks>
/// Keycloak is on another site than the app (<see cref="KeycloakServer"/>), so each response reaches the
/// callback as a cross-site form post, and only a <c>SameSite=None</c> CSRF cookie goes with it. One test
/// at a time: the app listens on a fixed port, which the realm's clients name.
/// </remarks>
public sealed class SamlBrowserTests
{
    private static async Task<(IPlaywright Playwright, IBrowser Browser)> LaunchAsync()
    {
        var playwright = await Playwright.CreateAsync();
        var browser = await playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions { Headless = true });
        return (playwright, browser);
    }

    /// <summary>Keycloak's sign-in form, filled in and sent.</summary>
    private static async Task SignInAtKeycloakAsync(IPage page, string user)
    {
        await page.Locator("#username").FillAsync(user);
        await page.Locator("#password").FillAsync($"{user}-password");
        await page.Locator("#kc-login").ClickAsync();
    }

    /// <summary>What the app's callback page ended on: <c>signed-in:registered</c>,
    /// <c>signed-in:returning</c>, or <c>error:{code}:{reason}:{ref}</c>.</summary>
    private static async Task<string> OutcomeAsync(IPage page)
    {
        await page.WaitForURLAsync($"{SamlTestApp.Url}/auth/callback**");
        var result = page.Locator("#result");
        await Assertions.Expect(result).Not.ToHaveTextAsync("working");
        return await result.InnerTextAsync();
    }

    private static async Task<string> SignInFromTheAppAsync(IBrowser browser, string client, string user)
    {
        var context = await browser.NewContextAsync();
        var page = await context.NewPageAsync();
        await page.GotoAsync($"{SamlTestApp.Url}/authstack/saml/{client}/login");
        await SignInAtKeycloakAsync(page, user);
        var outcome = await OutcomeAsync(page);
        await context.CloseAsync();
        return outcome;
    }

    [SkippableFact]
    public async Task A_new_person_signs_in_through_a_signed_response_and_registers()
    {
        KeycloakServer.SkipUnlessConfigured();
        await using var app = await SamlTestApp.StartAsync("kc-response");
        var (playwright, browser) = await LaunchAsync();
        using (playwright)
        await using (browser)
        {
            Assert.Equal("signed-in:registered", await SignInFromTheAppAsync(browser, "kc-response", "bob"));
        }
    }

    [SkippableFact]
    public async Task A_returning_person_signs_in_through_a_signed_assertion()
    {
        KeycloakServer.SkipUnlessConfigured();
        await using var app = await SamlTestApp.StartAsync("kc-assertion");
        var (playwright, browser) = await LaunchAsync();
        using (playwright)
        await using (browser)
        {
            Assert.Equal("signed-in:returning", await SignInFromTheAppAsync(browser, "kc-assertion", "ann"));
        }
    }

    [SkippableFact]
    public async Task A_persistent_name_id_signs_in_by_its_address_attribute()
    {
        KeycloakServer.SkipUnlessConfigured();
        await using var app = await SamlTestApp.StartAsync("kc-persistent");
        var (playwright, browser) = await LaunchAsync();
        using (playwright)
        await using (browser)
        {
            Assert.Equal("signed-in:returning", await SignInFromTheAppAsync(browser, "kc-persistent", "ann"));
        }
    }

    [SkippableFact]
    public async Task A_tile_click_at_the_idp_ends_signed_in_through_the_restart()
    {
        KeycloakServer.SkipUnlessConfigured();
        await using var app = await SamlTestApp.StartAsync("kc-response");
        var (playwright, browser) = await LaunchAsync();
        using (playwright)
        await using (browser)
        {
            var context = await browser.NewContextAsync();
            var page = await context.NewPageAsync();

            // Keycloak asks Ann to sign in, then posts the app a response it never asked for; the callback
            // sends her back through the app's own login, which Keycloak answers at once.
            await page.GotoAsync(KeycloakServer.TileUrl("kc-response"));
            await SignInAtKeycloakAsync(page, "ann");

            Assert.Equal("signed-in:returning", await OutcomeAsync(page));
            Assert.Contains(app.Logs.Lines, line => line.Contains("Unrequested SAML response for provider kc-response, restarted"));
        }
    }

    [SkippableFact]
    public async Task A_response_for_another_audience_shows_a_reference_that_finds_its_attempt()
    {
        KeycloakServer.SkipUnlessConfigured();
        await using var app = await SamlTestApp.StartAsync(SamlTestApp.WrongAudience);
        var (playwright, browser) = await LaunchAsync();
        using (playwright)
        await using (browser)
        {
            var context = await browser.NewContextAsync();
            var page = await context.NewPageAsync();

            // Keycloak's kc-elsewhere app has another entity ID than the app's provider: its tile posts a
            // response whose audience is that ID.
            await page.GotoAsync(KeycloakServer.TileUrl("kc-elsewhere"));
            await SignInAtKeycloakAsync(page, "ann");

            var outcome = (await OutcomeAsync(page)).Split(':');
            Assert.Equal(["error", "provider_setup_error", "audience"], outcome[..3]);
            var reference = outcome[3];
            Assert.Equal(8, reference.Length);

            var attempt = await app.FindAttemptAsync(SamlTestApp.WrongAudience, reference);
            Assert.Equal("audience", attempt.GetProperty("line").GetProperty("rule").GetString());
            Assert.Contains(
                "http://localhost:5299/saml/kc-elsewhere",
                attempt.GetProperty("facts").GetProperty("audiences").EnumerateArray().Select(a => a.GetString()));
        }
    }

    [SkippableFact]
    public async Task A_provider_added_through_the_admin_api_signs_in_through_sign_in_with_sso()
    {
        KeycloakServer.SkipUnlessConfigured();
        await using var app = await SamlTestApp.StartAsync(null);
        await app.AddStoredProviderAsync();
        var (playwright, browser) = await LaunchAsync();
        using (playwright)
        await using (browser)
        {
            var context = await browser.NewContextAsync();
            var page = await context.NewPageAsync();
            await page.GotoAsync($"{SamlTestApp.Url}/sign-in");

            // A domain no provider has finds none.
            await page.Locator("#email").FillAsync("eve@elsewhere.test");
            await page.Locator("#sso").ClickAsync();
            await Assertions.Expect(page.Locator("#message")).ToHaveTextAsync("sso_not_found");

            // Ann's domain finds the provider added through the admin API, whose login sends her to Keycloak.
            await page.Locator("#email").FillAsync("ann@acme.test");
            await page.Locator("#sso").ClickAsync();
            await SignInAtKeycloakAsync(page, "ann");

            Assert.Equal("signed-in:returning", await OutcomeAsync(page));
            Assert.Contains(app.Logs.Lines, line => line.Contains($"SAML AuthnRequest") && line.Contains(SamlTestApp.Stored));
        }
    }
}
