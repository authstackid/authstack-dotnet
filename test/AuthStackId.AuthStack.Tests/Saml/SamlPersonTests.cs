using AuthStackId.AuthStack.Saml;
using AuthStackId.AuthStack.Tests.TestSupport;

namespace AuthStackId.AuthStack.Tests.Saml;

/// <summary>Who an assertion names: the address from the NameID or an attribute, by the NameID's format.</summary>
public class SamlPersonTests
{
    private static SamlAssertion Assertion(string nameId, string? format, Dictionary<string, string[]>? attributes = null) =>
        new("_r", nameId, format,
            (attributes ?? []).ToDictionary(a => a.Key, a => (IReadOnlyList<string>)a.Value));

    [Fact]
    public void An_email_address_name_id_is_the_address_and_the_subject()
    {
        var person = SamlPerson.From(
            Assertion("Ann@Acme.com", SamlTestIdp.EmailFormat, new() { ["displayName"] = ["Ann Example"] }), out _);

        Assert.Equal(new SamlPerson("ann@acme.com", "ann@acme.com", "Ann Example"), person);
    }

    [Theory]
    [InlineData("mail")]
    [InlineData("email")]
    [InlineData("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress")]
    [InlineData("urn:oid:0.9.2342.19200300.100.1.3")]
    public void A_persistent_name_id_is_the_subject_and_an_attribute_the_address(string attribute)
    {
        var person = SamlPerson.From(
            Assertion("00u1abcd", SamlTestIdp.PersistentFormat, new() { [attribute] = ["ann@acme.com"] }), out _);

        Assert.Equal("ann@acme.com", person?.Email);
        Assert.Equal("00u1abcd", person?.Subject);
    }

    [Fact]
    public void A_persistent_name_id_without_an_address_attribute_names_no_one()
    {
        var person = SamlPerson.From(Assertion("ann@acme.com", SamlTestIdp.PersistentFormat), out var problem);

        // Not the NameID, even shaped like an address: a persistent NameID is an opaque id.
        Assert.Null(person);
        Assert.Contains(SamlTestIdp.PersistentFormat, problem);
    }

    [Fact]
    public void A_transient_name_id_names_no_one()
    {
        var person = SamlPerson.From(
            Assertion("_tmp1", SamlTestIdp.TransientFormat, new() { ["mail"] = ["ann@acme.com"] }), out var problem);

        Assert.Null(person);
        Assert.Contains("transient", problem);
    }

    [Fact]
    public void An_email_address_name_id_that_is_no_address_names_no_one() =>
        Assert.Null(SamlPerson.From(Assertion("ann", SamlTestIdp.EmailFormat), out _));

    [Fact]
    public void An_unspecified_name_id_that_is_an_address_is_the_address()
    {
        // Okta's default: the unspecified format, with the person's username, their address.
        var person = SamlPerson.From(Assertion("ann@acme.com", "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"), out _);

        Assert.Equal("ann@acme.com", person?.Email);
    }

    [Fact]
    public void An_address_attribute_wins_over_an_unspecified_name_id()
    {
        var person = SamlPerson.From(
            Assertion("ann.example", null, new() { ["email"] = ["ann@acme.com"] }), out _);

        Assert.Equal("ann@acme.com", person?.Email);
        Assert.Equal("ann.example", person?.Subject);
    }

    [Theory]
    [InlineData("givenName", "sn")]
    [InlineData("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname")]
    [InlineData("firstName", "lastName")]
    public void The_name_is_given_and_family_name_without_a_display_name(string given, string family)
    {
        var person = SamlPerson.From(
            Assertion("ann@acme.com", SamlTestIdp.EmailFormat, new() { [given] = ["Ann"], [family] = ["Example"] }), out _);

        Assert.Equal("Ann Example", person?.Name);
    }

    [Fact]
    public void The_name_is_the_address_without_name_attributes() =>
        Assert.Equal("ann@acme.com", SamlPerson.From(Assertion("ann@acme.com", SamlTestIdp.EmailFormat), out _)?.Name);
}
