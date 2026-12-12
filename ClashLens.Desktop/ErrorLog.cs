using System.IO;
using System.Text;

namespace ClashLens.Desktop;

internal sealed class ErrorLog(string directory)
{
    public static ErrorLog Local { get; } = new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClashLens", "logs"));

    public string? Write(Exception error, string phase, string version)
    {
        try
        {
            Directory.CreateDirectory(directory);
            var now = DateTimeOffset.Now;
            var path = Path.Combine(directory, $"error-{now:yyyyMMdd-HHmmss-fff}-{Guid.NewGuid():N}.txt");
            using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
            using var writer = new StreamWriter(output, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            writer.WriteLine($"ClashLens {version}");
            writer.WriteLine($"Time: {now:O}");
            writer.WriteLine($"Phase: {phase}");
            writer.WriteLine($"OS: {Environment.OSVersion}; 64-bit process: {Environment.Is64BitProcess}; CLR: {Environment.Version}");
            writer.WriteLine();
            writer.WriteLine(error.ToString());
            writer.Flush();
            return path;
        }
        catch (Exception failure) when (failure is IOException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }
}
