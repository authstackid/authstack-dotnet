namespace AuthStackId.AuthStack.Licensing;

/// <summary>What AuthStack makes of the license key it was given. Only <see cref="Licensed"/> lifts
/// the attribution the license requires; every other value is Unregistered Use, and
/// <see cref="Expired"/> is the one with a header value of its own.</summary>
internal enum LicenseKeyStatus
{
    /// <summary>The key is valid for this product and this major version, and within its term.</summary>
    Licensed,

    /// <summary>No key was set: free evaluation use, which needs no warning beyond the notice at startup.</summary>
    NoKey,

    /// <summary>The key's signature checked out, and its <c>exp</c> has passed.</summary>
    Expired,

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
