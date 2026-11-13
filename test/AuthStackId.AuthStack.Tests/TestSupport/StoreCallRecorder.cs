using System.Reflection;
using System.Runtime.ExceptionServices;
using Microsoft.Extensions.DependencyInjection;

namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>Writes down every call the app makes to its stores, in order, as
/// <c>IAuthStackMagicLinkStore.StoreAsync</c>, so a test can compare the store work of two requests.
/// <see cref="RecordStores"/> wraps each store interface registered in AuthStack's storage namespace.</summary>
public sealed class StoreCallRecorder
{
    private const string StorageNamespace = "AuthStackId.AuthStack.Storage";

    private readonly Lock _lock = new();
    private readonly List<string> _calls = [];

    /// <summary>Wraps every store the services hold so that its calls are recorded here. Call it
    /// after the stores are registered.</summary>
    public void RecordStores(IServiceCollection services)
    {
        var stores = services
            .Where(d => d.ServiceType.IsInterface && d.ServiceType.Namespace == StorageNamespace)
            .Select(d => d.ServiceType)
            .Distinct()
            .ToList();

        foreach (var store in stores)
        {
            // The last registration is the one the app resolves.
            var inner = services.Last(d => d.ServiceType == store);
            services.Add(ServiceDescriptor.Describe(
                store, sp => RecordingProxy.Wrap(store, Build(sp, inner), this), inner.Lifetime));
        }
    }

    /// <summary>The calls since the last take, which starts the list again.</summary>
    public IReadOnlyList<string> TakeCalls()
    {
        lock (_lock)
        {
            var calls = _calls.ToList();
            _calls.Clear();
            return calls;
        }
    }

    private void Add(string call)
    {
        lock (_lock)
            _calls.Add(call);
    }

    private static object Build(IServiceProvider sp, ServiceDescriptor descriptor) =>
        descriptor.ImplementationInstance
        ?? descriptor.ImplementationFactory?.Invoke(sp)
        ?? ActivatorUtilities.CreateInstance(sp, descriptor.ImplementationType!);

    /// <summary>Passes each call on to the store it wraps, after writing it down.</summary>
    public class RecordingProxy : DispatchProxy
    {
        private object _inner = null!;
        private StoreCallRecorder _recorder = null!;
        private string _storeName = null!;

        internal static object Wrap(Type store, object inner, StoreCallRecorder recorder)
        {
            var proxy = (RecordingProxy)Create(store, typeof(RecordingProxy));
            proxy._inner = inner;
            proxy._recorder = recorder;
            proxy._storeName = store.Name;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            ArgumentNullException.ThrowIfNull(targetMethod);
            _recorder.Add($"{_storeName}.{targetMethod.Name}");
            try
            {
                return targetMethod.Invoke(_inner, args);
            }
            catch (TargetInvocationException ex) when (ex.InnerException is not null)
            {
                ExceptionDispatchInfo.Throw(ex.InnerException);
                throw;
            }
        }
    }
}
