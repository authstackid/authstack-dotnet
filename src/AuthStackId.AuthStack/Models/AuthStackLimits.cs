namespace AuthStackId.AuthStack.Models;

/// <summary>The longest values the library keeps. They are the sizes of the EF Core columns that hold
/// them, so a longer value would be an error from the database on that store and kept whole on the
/// others; a test holds the two equal.</summary>
internal static class AuthStackLimits
{
    /// <summary>A user's display name, in UTF-16 code units.</summary>
    internal const int NameLength = 256;

    /// <summary>The reason an admin gives for locking an account.</summary>
    internal const int LockReasonLength = 500;

    /// <summary><paramref name="value"/> cut to at most <paramref name="maxLength"/> code units, never
    /// between the two halves of a surrogate pair.</summary>
    internal static string Clamp(string value, int maxLength)
    {
        if (value.Length <= maxLength)
            return value;

        var end = char.IsHighSurrogate(value[maxLength - 1]) ? maxLength - 1 : maxLength;
        return value[..end];
    }
}
