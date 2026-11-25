namespace AuthStackId.AuthStack.Tests.TestSupport;

/// <summary>Where the store tests find a real Redis, DynamoDB Local, PostgreSQL and SQL Server, named by
/// environment variables. A test that needs one skips when its variable is not set, so the suite
/// still runs on a machine with none. In CI (<c>CI=true</c>) an unset variable fails the test
/// instead, so a workflow that loses its servers cannot turn these tests into silent skips.
/// <list type="bullet">
/// <item><c>AUTHSTACK_TEST_REDIS</c>, such as <c>localhost:6379</c></item>
/// <item><c>AUTHSTACK_TEST_DYNAMODB</c>, such as <c>http://localhost:8000</c>: the one in <c>_local</c>
/// works, since every test makes tables of its own under a unique prefix and deletes them</item>
/// <item><c>AUTHSTACK_TEST_POSTGRES</c>, a connection string with no database, such as
/// <c>Host=localhost;Username=local;Password=local</c> for the one in <c>_local</c></item>
/// <item><c>AUTHSTACK_TEST_SQLSERVER</c>, a connection string with no database, such as
/// <c>Server=localhost;User Id=sa;Password=Local-dev-1;TrustServerCertificate=true</c> for the one in
/// <c>_local</c>. On PostgreSQL and SQL Server every test makes a database of its own and drops it, so
/// the user needs the right to create databases</item>
/// </list></summary>
internal static class StoreServers
{
    public static string Redis => Require("AUTHSTACK_TEST_REDIS");

    public static string DynamoDb => Require("AUTHSTACK_TEST_DYNAMODB");

    public static string PostgreSql => Require("AUTHSTACK_TEST_POSTGRES");

    public static string SqlServer => Require("AUTHSTACK_TEST_SQLSERVER");

    private static string Require(string variable)
    {
        var value = Environment.GetEnvironmentVariable(variable);
        if (!string.IsNullOrWhiteSpace(value)) return value;

        if (Environment.GetEnvironmentVariable("CI") == "true")
            throw new InvalidOperationException($"{variable} is not set, and CI must run the store tests against a real server.");

        Skip.If(true, $"{variable} is not set.");
        return string.Empty;
    }
}
