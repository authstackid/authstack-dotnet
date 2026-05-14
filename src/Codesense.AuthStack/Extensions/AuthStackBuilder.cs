using Codesense.AuthStack.Hooks;
using Microsoft.Extensions.DependencyInjection;

namespace Codesense.AuthStack.Extensions;

/// <summary>Fluent builder returned by AddCodesenseAuthKit() for chaining storage and hook registration.</summary>
public class AuthStackBuilder(IServiceCollection services)
{
    public IServiceCollection Services { get; } = services;

    public AuthStackBuilder WithHooks<T>() where T : class, IAuthStackHooks
    {
        Services.AddScoped<IAuthStackHooks, T>();
        return this;
    }
}
