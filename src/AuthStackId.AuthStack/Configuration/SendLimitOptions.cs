namespace AuthStackId.AuthStack.Configuration;

/// <summary>How many emails one address may be sent within a window. The count is per address and
/// does not depend on whether the address has an account, so a refusal says nothing about one.
/// Limiting per client is not done here: that belongs to the app's gateway or middleware.</summary>
public class SendLimitOptions
{
    /// <summary>The most emails one address is sent in a window.</summary>
    public int MaxSends { get; set; }

    /// <summary>How long a window lasts, counted from the first send in it.</summary>
    public int WindowMinutes { get; set; }

    /// <summary><see cref="WindowMinutes"/> as a span.</summary>
    public TimeSpan Window => TimeSpan.FromMinutes(WindowMinutes);

    internal void AddErrors(string setting, List<string> errors)
    {
        if (MaxSends <= 0)
            errors.Add($"AuthStack {setting} MaxSends must be greater than zero.");

        if (WindowMinutes <= 0)
            errors.Add($"AuthStack {setting} WindowMinutes must be greater than zero.");
    }
}
