namespace NetworkAnalyzer.Infrastructure.Tests;

internal static class TestWait
{
    public static async Task UntilAsync(Func<bool> condition, string description, int timeoutMilliseconds = 10_000)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMilliseconds);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline)
            {
                Assert.Fail($"Tempo esgotado aguardando: {description}");
            }

            await Task.Delay(5, TestContext.Current.CancellationToken);
        }
    }
}
