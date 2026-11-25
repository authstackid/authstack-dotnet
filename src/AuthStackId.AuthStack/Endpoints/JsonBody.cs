using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>A route's JSON body, read so that one that is missing, isn't JSON or doesn't read is
/// answered in the contract's error shape. ASP.NET's own binding answers those with a 400 or a 415
/// and no body.</summary>
/// <remarks>
/// <para>
/// A route takes it as a parameter, which ASP.NET binds through <see cref="BindAsync"/>, and answers
/// <see cref="Error"/> when <see cref="Failed"/> is true. The body is read with the options the
/// answers are written with (<see cref="ContractResults.Json"/>), so the app's JSON settings can't
/// change what a route reads, as they can't change what it writes.
/// </para>
/// <para>
/// A body sent as anything but JSON is refused unread, as ASP.NET's binding refuses it. A form on
/// another site can post <c>text/plain</c> without a preflight, but not <c>application/json</c>, so
/// reading JSON only keeps such a post from acting.
/// </para>
/// <para>
/// The body is read as UTF-8 whatever charset the content type names. RFC 8259 requires JSON to be
/// UTF-8 and defines no charset parameter for it, so no charset can make the read fail on its own:
/// ASP.NET's reader looks the charset up and throws, a 500, for one it can't find.
/// </para>
/// </remarks>
internal sealed class JsonBody<T> : IBindableFromHttpContext<JsonBody<T>> where T : class
{
    private JsonBody(T? value, IResult? error)
    {
        Value = value;
        Error = error;
    }

    /// <summary>The body, when it was read.</summary>
    internal T? Value { get; }

    /// <summary>The answer for a body that couldn't be read: a 400 <c>validation_error</c> whose
    /// message says why.</summary>
    internal IResult? Error { get; }

    /// <summary>Whether the body couldn't be read, so the route answers <see cref="Error"/>.</summary>
    [MemberNotNullWhen(true, nameof(Error))]
    [MemberNotNullWhen(false, nameof(Value))]
    internal bool Failed => Error is not null;

    /// <summary>Reads the request's body. Never null: a body that can't be read is a
    /// <see cref="JsonBody{T}"/> that <see cref="Failed"/>, which the route answers.</summary>
    public static async ValueTask<JsonBody<T>?> BindAsync(HttpContext context, ParameterInfo parameter)
    {
        var request = context.Request;
        if (request.ContentLength == 0 || context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody == false)
            return Invalid(StatusCodes.Status400BadRequest, "A JSON body is required.");
        if (!request.HasJsonContentType())
            return Invalid(StatusCodes.Status400BadRequest, "The body must be sent as application/json.");

        try
        {
            var value = await JsonSerializer.DeserializeAsync<T>(request.Body, ContractResults.Json, context.RequestAborted);
            return value is null
                ? Invalid(StatusCodes.Status400BadRequest, "The body isn't JSON this route can read.")
                : new JsonBody<T>(value, null);
        }
        catch (JsonException)
        {
            return Invalid(StatusCodes.Status400BadRequest, "The body isn't JSON this route can read.");
        }
        catch (IOException ex)
        {
            // The body couldn't be read to its end: over the server's size limit (a 413), or the
            // client went away. Caught as ASP.NET's binding catches it, so it isn't logged as an
            // unhandled error.
            var status = ex is BadHttpRequestException bad ? bad.StatusCode : StatusCodes.Status400BadRequest;
            return Invalid(status, "The body couldn't be read.");
        }
    }

    private static JsonBody<T> Invalid(int statusCode, string message) =>
        new(null, ContractResults.Error(statusCode, AuthStackErrorCodes.ValidationError, message));
}
