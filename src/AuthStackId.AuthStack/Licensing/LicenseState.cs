namespace AuthStackId.AuthStack.Licensing;

/// <summary>The state the <c>X-AuthStack</c> header reports, and the sign-in components read to
/// decide whether to show the attribution the license requires.</summary>
internal enum LicenseState
{
    /// <summary>A valid key: <c>ok</c>.</summary>
    Ok,

    /// <summary>No valid key: <c>unregistered</c>.</summary>
    Unregistered,

    /// <summary>A key whose term and grace have run out: <c>expired</c>.</summary>
    Expired,
}
