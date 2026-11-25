using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;

namespace AuthStackId.AuthStack.Endpoints;

/// <summary>JSON answers in the shapes the endpoint contract (<c>spec/openapi.yaml</c> in the
/// authstack repo) describes, and the one error shape, <c>{ error, message }</c>.</summary>
/// <remarks>
/// They are written with options of AuthStack's own rather than the app's, as the admin API's are,
/// so an app's JSON settings can't rename a field the frontend reads. A field with no value is left
/// out rather than sent as null, which the contract doesn't allow: a sign-in with no
/// <c>redirectUrl</c> has none.
/// </remarks>
internal static class ContractResults
{
    /// <summary>AuthStack's own JSON options: the answers are written with them, and the bodies the
    /// routes take are read with them (<see cref="JsonBody{T}"/>).</summary>
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>A 200 with the given body.</summary>
    internal static IResult Ok(object body) => Results.Json(body, Json);

    /// <summary>An error body: <paramref name="code"/> is one of <see cref="AuthStackErrorCodes"/>,
    /// and <paramref name="message"/> is for a person, never an exception's text.</summary>
    internal static IResult Error(int statusCode, string code, string message) =>
        Results.Json(new { error = code, message }, Json, statusCode: statusCode);

    /// <summary>A 500 for a failure of the backend's own, such as an email it could not build.</summary>
    internal static IResult ServerError(string message) =>
        Error(StatusCodes.Status500InternalServerError, AuthStackErrorCodes.ServerError, message);
}
