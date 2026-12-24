namespace AuthStackId.AuthStack.Licensing;

/// <summary>What AuthStack makes of the license key it was given. Only <see cref="Licensed"/> lifts
/// the attribution the license requires; every other value leaves it showing, and
/// <see cref="Expired"/>, a Community key past its date, is the one with a header value of its own.</summary>
internal enum LicenseKeyStatus
{
    /// <summary>The key is valid for this product, and covers this build: a Community key for this major
    /// version before its date, or a paid key whose term ended no earlier than this build's release day.</summary>
    Licensed,

    /// <summary>No key was set: the attribution shows, and the warning at startup says why.</summary>
    NoKey,

    /// <summary>The key's signature checked out, and its <c>exp</c> has passed by the clock.</summary>
    Expired,

    /// <summary>A paid key whose term ended before this build was released: it works on the versions
    /// released by then, not on this one. The header says <c>unregistered</c>, as for a key issued for
    /// another major version, since a paid key never expires.</summary>
    ReleasedAfterTerm,

    /// <summary>The key was issued for another major version of AuthStack.</summary>
    VersionMismatch,

    /// <summary>The key verified, but was issued for another Codesense product.</summary>
    WrongProduct,

    /// <summary>The key names a signing key this build does not trust: one from another environment,
    /// or newer than this build.</summary>
    UnknownKey,

    /// <summary>The key names a trusted signing key, but the signature over its payload does not check out.</summary>
    BadSignature,

    /// <summary>The key cannot be read: bad Base64, bad JSON, or a claim missing.</summary>
    Malformed,
}
