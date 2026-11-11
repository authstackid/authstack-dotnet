using AuthStackId.AuthStack.Models;

namespace AuthStackId.AuthStack.Services;

/// <summary>What <see cref="SessionAdmission"/> decided: the user the session may give a token to, or
/// the code of the refusal.</summary>
internal readonly record struct Admission(AuthStackUser? User, string? RefusalCode);
