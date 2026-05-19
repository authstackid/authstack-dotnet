namespace AuthStackId.AuthStack.Storage.Dynamo;

public class DynamoOptions
{
    /// <summary>Prefix applied to all table names, e.g. "rla-" → "rla-users", "rla-sessions".
    /// Include the separator: "rla-" not "rla".</summary>
    public string TablePrefix { get; set; } = string.Empty;

    /// <summary>Override the DynamoDB endpoint — used for DynamoDB Local in development.
    /// Leave null/empty in production; the client resolves the regional endpoint automatically.</summary>
    public string? ServiceUrl { get; set; }
}
