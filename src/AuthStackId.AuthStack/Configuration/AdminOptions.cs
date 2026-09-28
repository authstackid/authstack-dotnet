using Microsoft.AspNetCore.Http;

namespace AuthStackId.AuthStack.Configuration;

/// <summary>Configures the admin area mapped by AuthStackBuilder.AddAdmin(). Nothing is mapped until
/// AllowAccess is called — an app that wants the area opts in explicitly by naming who may see it.</summary>
public class AdminOptions
{
    internal Func<HttpContext, ValueTask<bool>>? AccessCheck { get; private set; }

    /// <summary>The predicate that decides who may see the admin area. AuthStack validates its own
    /// admin API token and sets HttpContext.User before calling this, so the predicate can inspect
    /// the signed-in user's claims without relying on the app's own JWT bearer setup.</summary>
    public AdminOptions AllowAccess(Func<HttpContext, ValueTask<bool>> check)
    {
        ArgumentNullException.ThrowIfNull(check);
        AccessCheck = check;
        return this;
    }
}
