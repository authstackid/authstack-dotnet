namespace AuthStackId.AuthStack.Saml;

/// <summary>What a SAML response that passed every check says: read from the one assertion whose
/// signature was checked, or from the response whose signature covers it.</summary>
/// <param name="InResponseTo">The id of the AuthnRequest this answers, taken from what a signature covers;
/// null for a response nobody asked for, such as a tile click in the IdP's dashboard.</param>
/// <param name="NameId">The NameID's whole text.</param>
/// <param name="NameIdFormat">The NameID's format URI, or null when the IdP sent none.</param>
/// <param name="Attributes">The assertion's attributes by name, each with its values in order.</param>
internal sealed record SamlAssertion(
    string? InResponseTo,
    string NameId,
    string? NameIdFormat,
    IReadOnlyDictionary<string, IReadOnlyList<string>> Attributes);
