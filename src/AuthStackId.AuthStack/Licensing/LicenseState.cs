namespace AuthStackId.AuthStack.Licensing;

/// <summary>The state the <c>X-AuthStack</c> header reports, and the sign-in components read to
/// decide whether to show the attribution the license requires.</summary>
internal enum LicenseState
{
    /// <summary>A valid key: <c>ok</c>.</summary>
    Ok,

    /// <summary>No valid key for this build: <c>unregistered</c>. A paid key on a build released after its
    /// term too, as a key for another major version.</summary>
    Unregistered,

    /// <summary>A Community key whose term and grace have run out by the clock: <c>expired</c>.</summary>
    Expired,
}
