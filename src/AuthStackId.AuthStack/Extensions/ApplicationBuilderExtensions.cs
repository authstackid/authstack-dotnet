using System.Security.Claims;
using AuthStackId.AuthStack.Endpoints;
using AuthStackId.AuthStack.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Extensions;

public static class ApplicationBuilderExtensions
{
    /// <summary>Refuses every request from a locked user, not just their next sign-in or refresh.
    /// Access tokens already issued stay valid until they expire (15 minutes by default) — a locked
    /// user can act with one until it does unless this is turned on. Opt-in: call after
    /// UseAuthentication() (or wherever HttpContext.User is populated from the access token), before
    /// any endpoint that should be denied to a locked user. AuthStack's own admin API and sign-in
    /// routes already refuse a locked user without this — it is for the app's own routes.</summary>
    /// <param name="cacheDuration">How long a "not locked" answer is trusted before checking again —
    /// per process/Lambda instance, not shared. 15 seconds by default: short enough that a lock
    /// takes effect quickly, long enough to spare a store read on every request.</param>
    public static IApplicationBuilder UseAuthStackLockGate(
        this IApplicationBuilder app, TimeSpan? cacheDuration = null)
    {
        var duration = cacheDuration ?? TimeSpan.FromSeconds(15);

        return app.Use(async (context, next) =>
        {
            // "sub" is the claim AuthStack's own access token carries, but most JWT bearer
            // handlers remap it to ClaimTypes.NameIdentifier on the way in (ASP.NET's default
            // inbound claim mapping), so the app's own HttpContext.User carries that name instead —
            // check both rather than silently never firing under the common default.
            var userId = context.User.FindFirst("sub")?.Value
                ?? context.User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            if (userId is null)
            {
                await next(context);
                return;
            }

            var cache = context.RequestServices.GetRequiredService<IMemoryCache>();
            var locked = await cache.GetOrCreateAsync($"authstack:locked:{userId}", async entry =>
            {
                entry.AbsoluteExpirationRelativeToNow = duration;
                var users = context.RequestServices.GetRequiredService<IAuthStackUserStore>();
                var user = await users.GetAsync(userId);
                return user?.LockedAt is not null;
            });

            if (locked)
            {
                await ContractResults.Error(
                        StatusCodes.Status401Unauthorized, AuthStackErrorCodes.UserLocked, "This account has been locked.")
                    .ExecuteAsync(context);
                return;
            }

            await next(context);
        });
    }
}
