using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class AppLogTests
{
    [Fact]
    public void WriteSavesContextAndExceptionToTheCurrentFile()
    {
        var folder = Path.Combine(Path.GetTempPath(), $"micron-applog-{Guid.NewGuid():N}");
        var original = AppLog.Folder;
        AppLog.Folder = folder;
        try
        {
            var path = AppLog.Write("Testing the crash log", new InvalidOperationException("boom"));

            Assert.Equal(AppLog.CurrentFile, path);
            var text = File.ReadAllText(path);
            Assert.Contains("Testing the crash log", text);
            Assert.Contains("InvalidOperationException", text);
            Assert.Contains("boom", text);
        }
        finally
        {
            AppLog.Folder = original;
            if (Directory.Exists(folder))
                Directory.Delete(folder, recursive: true);
        }
    }
}
