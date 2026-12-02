namespace AuthStackId.AuthStack.BrowserTests;

/// <summary>The Keycloak the browser tests sign in at, named by <c>AUTHSTACK_TEST_KEYCLOAK</c>, such as
/// <c>http://127.0.0.1:8080</c>, with the realm in <c>keycloak/authstack-test-realm.json</c> imported.</summary>
/// <remarks>
/// <para>
/// Reach it by <c>127.0.0.1</c>, never <c>localhost</c>: the test app is on <c>localhost</c>, and a page
/// on <c>127.0.0.1</c> is another site, so the IdP's form post to the callback is cross-site, as it is in
/// production. On the same site, a Lax cookie would pass too, and the test would prove nothing about the
/// callback's <c>SameSite=None</c> one.
/// </para>
/// <para>
/// CI runs them in a step of its own, which starts Keycloak and sets the variable; the solution's test
/// step leaves it unset, and they skip there. To run them on a machine with Docker, from the repo's root:
/// <code>
/// docker run -d --name authstack-keycloak -p 8080:8080 \
///   -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
///   -v "$PWD/test/AuthStackId.AuthStack.BrowserTests/keycloak:/opt/keycloak/data/import:ro" \
///   quay.io/keycloak/keycloak:26.8.1 start-dev --import-realm
/// dotnet build test/AuthStackId.AuthStack.BrowserTests
/// pwsh test/AuthStackId.AuthStack.BrowserTests/bin/Debug/net10.0/playwright.ps1 install chromium
/// AUTHSTACK_TEST_KEYCLOAK=http://127.0.0.1:8080 dotnet test test/AuthStackId.AuthStack.BrowserTests
/// </code>
/// </para>
/// </remarks>
internal static class KeycloakServer
{
    public const string Realm = "authstack-test";

    /// <summary>Keycloak's address, or null when the tests are to skip.</summary>
    public static string? Url => Environment.GetEnvironmentVariable("AUTHSTACK_TEST_KEYCLOAK")?.TrimEnd('/');

    /// <summary>The realm's SAML IdP metadata, which the test app's providers read.</summary>
    public static string MetadataUrl => $"{Url}/realms/{Realm}/protocol/saml/descriptor";

    /// <summary>The link of a client's tile in Keycloak: it posts the client a response nobody asked for.</summary>
    public static string TileUrl(string client) => $"{Url}/realms/{Realm}/protocol/saml/clients/{client}";

    public static void SkipUnlessConfigured() =>
        Skip.If(Url is null, "AUTHSTACK_TEST_KEYCLOAK is not set: no Keycloak to sign in at (see KeycloakServer).");
}
