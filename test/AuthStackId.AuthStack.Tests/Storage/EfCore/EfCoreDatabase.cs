namespace AuthStackId.AuthStack.Tests.Storage.EfCore;

/// <summary>The databases the EF Core stores support, and every EF Core store test runs on.</summary>
public enum EfCoreDatabase
{
    Sqlite,
    PostgreSql,
    SqlServer,
}
