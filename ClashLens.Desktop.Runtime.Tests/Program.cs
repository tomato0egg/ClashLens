using System.Text;
using ClashLens.Desktop;

var left = new Dictionary<string, byte[]>(StringComparer.Ordinal)
{
    ["WinDivert.dll"] = Encoding.UTF8.GetBytes("dll bytes"),
    ["ClashLensCore.exe"] = Encoding.UTF8.GetBytes("core bytes")
};
var right = new Dictionary<string, byte[]>(StringComparer.Ordinal)
{
    ["ClashLensCore.exe"] = Encoding.UTF8.GetBytes("core bytes"),
    ["WinDivert.dll"] = Encoding.UTF8.GetBytes("dll bytes")
};

Assert(ProtectedRuntime.ComputeBundleDigest(left) == ProtectedRuntime.ComputeBundleDigest(right),
    "resource order must not change the content-addressed directory");
Assert(ProtectedRuntime.ComputeBundleDigest(left) == "F115945EBC920DB9B0D6D16A0F7F07167D97D4C0F14794AE7061626A3A97BCAD",
    "bundle digest must remain a stable hash of resource names and contents");

var changed = new Dictionary<string, byte[]>(left, StringComparer.Ordinal)
{
    ["WinDivert.dll"] = Encoding.UTF8.GetBytes("modified dll")
};
Assert(ProtectedRuntime.ComputeBundleDigest(left) != ProtectedRuntime.ComputeBundleDigest(changed),
    "changed resource bytes must select a different runtime directory");

var trustedBytes = Encoding.UTF8.GetBytes("trusted");
Assert(ProtectedRuntime.MatchesSha256(trustedBytes, "A9A089195C68D2ADEEE23BEAA2C3A93B1D4CDF09046E7A9E520B3B166DFF3E6A"),
    "pinned content must match its SHA-256 digest");
Assert(!ProtectedRuntime.MatchesSha256(Encoding.UTF8.GetBytes("tampered"), "A9A089195C68D2ADEEE23BEAA2C3A93B1D4CDF09046E7A9E520B3B166DFF3E6A"),
    "modified content must fail integrity verification");
Assert(!ProtectedRuntime.MatchesSha256(trustedBytes, "not-a-hash"),
    "malformed digest must fail closed");

Console.WriteLine("5 protected-runtime integrity checks passed");

var logDirectory = Path.Combine(Path.GetTempPath(), "clashlens-errorlog-check-" + Guid.NewGuid().ToString("N"));
try
{
    var log = new ErrorLog(logDirectory);
    var problem = new InvalidOperationException("row display failed", new ArgumentException("read-only display property"));
    var first = log.Write(problem, "UI dispatcher", "1.3.1");
    var second = log.Write(new IOException("core startup failed"), "core startup", "1.3.1");
    Assert(first is not null && second is not null && first != second && File.Exists(first) && File.Exists(second),
        "consecutive errors must save separate files rather than overwrite the first report");
    var contents = File.ReadAllText(first!);
    Assert(contents.Contains("row display failed") && contents.Contains("read-only display property")
        && contents.Contains("UI dispatcher") && contents.Contains("1.3.1"),
        "an actual report must preserve the nested exception, phase and version for diagnosis");
    var blocked = Path.Combine(logDirectory, "file-instead-of-directory");
    File.WriteAllText(blocked, "existing file");
    Assert(new ErrorLog(blocked).Write(problem, "startup", "1.3.1") is null,
        "logging to an unwritable destination must not throw another startup exception");
    Console.WriteLine("3 local error-log checks passed");
}
finally
{
    if (Directory.Exists(logDirectory)) Directory.Delete(logDirectory, recursive: true);
}

static void Assert(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}
