using AuthStackId.AuthStack.Configuration;
using AuthStackId.AuthStack.Email;
using AuthStackId.AuthStack.Hooks;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Extensions;

/// <summary>Fluent builder returned by AddAuthStack() for chaining storage and hook registration.</summary>
public class AuthStackBuilder(IServiceCollection services)
{
    public IServiceCollection Services { get; } = services;

    public AuthStackBuilder WithHooks<T>() where T : class, IAuthStackHooks
    {
        Services.AddScoped<IAuthStackHooks, T>();
        return this;
    }

    /// <summary>Turns on the admin area at {prefix}/admin — sign-in stats, a user list and each user's
    /// sessions, from data AuthStack already has. Maps nothing until AllowAccess is called inside
    /// configure; see AdminOptions.AllowAccess.</summary>
    public AuthStackBuilder AddAdmin(Action<AdminOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);
        var options = new AdminOptions();
        configure(options);
        Services.AddSingleton(options);
        return this;
    }

    /// <summary>Registers a custom magic-link email template class, replacing the built-in default.</summary>
    public AuthStackBuilder UseMagicLinkTemplate<T>() where T : class, IMagicLinkEmailTemplate
    {
        // Replace the default registration — last registration wins in ASP.NET Core DI.
        Services.AddSingleton<IMagicLinkEmailTemplate, T>();
        return this;
    }

    /// <summary>Registers an inline magic-link email template factory, replacing the built-in default.
    /// Use for simple overrides that don't warrant a full class.</summary>
    public AuthStackBuilder UseMagicLinkTemplate(
        Func<MagicLinkTemplateContext, Task<MagicLinkEmailContent>> buildAsync)
    {
        Services.AddSingleton<IMagicLinkEmailTemplate>(new DelegateEmailTemplate(buildAsync));
        return this;
    }

    private sealed class DelegateEmailTemplate(
        Func<MagicLinkTemplateContext, Task<MagicLinkEmailContent>> buildAsync) : IMagicLinkEmailTemplate
    {
        public Task<MagicLinkEmailContent> BuildAsync(MagicLinkTemplateContext ctx) => buildAsync(ctx);
    }
}
