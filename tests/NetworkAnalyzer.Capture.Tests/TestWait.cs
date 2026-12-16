namespace NetworkAnalyzer.Capture.Tests;

internal static class TestWait
{
    public static async Task UntilAsync(Func<bool> condition, string description, int timeoutMilliseconds = 5000)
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
