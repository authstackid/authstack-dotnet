namespace Codesense.AuthStack.Storage.Dynamo;

public class DynamoOptions
{
    /// <summary>Prefix applied to all table names, e.g. "rla-" → "rla-users", "rla-sessions".
    /// Include the separator: "rla-" not "rla".</summary>
    public string TablePrefix { get; set; } = string.Empty;
}
