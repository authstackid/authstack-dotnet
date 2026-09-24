using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Storage;

/// <summary>
/// Converts <see cref="EmailVerification"/> to and from the text form stores persist.
/// </summary>
/// <remarks>
/// Shared so every store agrees. The name is stored rather than the ordinal: reordering or
/// inserting an enum member would otherwise silently change what an already-written row means,
/// and this value records why a sign-in was trusted.
/// </remarks>
internal static class EmailVerificationText
{
    internal static string? ToText(EmailVerification? value) => value?.ToString();

    /// <summary>Unrecognised or absent text reads back as null rather than throwing — a state row
    /// written before this field existed is missing it, not corrupt.</summary>
    internal static EmailVerification? FromText(string? text) =>
        Enum.TryParse<EmailVerification>(text, out var parsed) ? parsed : null;
}
