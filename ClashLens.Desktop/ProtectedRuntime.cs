using System.IO;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace ClashLens.Desktop;

internal sealed class ProtectedRuntime : IDisposable
{
    private const string WinDivertDllHash = "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";
    private const string WinDivertDriverHash = "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";
    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier AdministratorsSid => new(WellKnownSidType.BuiltinAdministratorsSid, null);
    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier SystemSid => new(WellKnownSidType.LocalSystemSid, null);
    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier TrustedInstallerSid => new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    [SupportedOSPlatform("windows")]
    private static FileSystemRights WriteRights => FileSystemRights.Write
        | FileSystemRights.Delete
        | FileSystemRights.DeleteSubdirectoriesAndFiles
        | FileSystemRights.ChangePermissions
        | FileSystemRights.TakeOwnership;

    private readonly List<FileStream> _locks;

    private ProtectedRuntime(string directory, List<FileStream> locks)
    {
        DirectoryPath = directory;
        CorePath = Path.Combine(directory, "ClashLensCore.exe");
        _locks = locks;
    }

    public string DirectoryPath { get; }
    public string CorePath { get; }

    [SupportedOSPlatform("windows")]
    public static async Task<ProtectedRuntime> PrepareAsync(Assembly assembly, string version, CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("受保护的监控运行时仅支持 Windows。");

        using (var identity = WindowsIdentity.GetCurrent())
        {
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new UnauthorizedAccessException("请通过 Windows 管理员权限启动 ClashLens。");
        }

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (string.IsNullOrWhiteSpace(programFiles))
            throw new InvalidOperationException("无法定位受保护的 Program Files 目录。");
        programFiles = Path.GetFullPath(programFiles);
        RejectReparseComponents(programFiles);
        ValidateSecureDirectory(programFiles);

        var assets = await ReadAssetsAsync(assembly, cancellationToken);
        if (!MatchesSha256(assets["WinDivert.dll"], WinDivertDllHash)
            || !MatchesSha256(assets["WinDivert64.sys"], WinDivertDriverHash))
            throw new InvalidDataException("内嵌 WinDivert 运行时与已固定的官方 x64 版本不匹配。");

        var bundleDigest = ComputeBundleDigest(assets);
        var runtimeRoot = Path.Combine(programFiles, "ClashLens", "runtime");
        EnsureSecureDirectory(programFiles, Path.Combine(programFiles, "ClashLens"));
        EnsureSecureDirectory(programFiles, runtimeRoot);
        var directory = Path.Combine(runtimeRoot, $"{version}-{bundleDigest}");
        EnsureSecureDirectory(programFiles, directory);

        var locks = new List<FileStream>(assets.Count);
        try
        {
            foreach (var (name, content) in assets)
                await EnsureVerifiedFileAsync(directory, name, content, cancellationToken);

            RejectReparseComponents(directory);
            ValidateSecureDirectory(directory);
            foreach (var name in assets.Keys)
            {
                var path = Path.Combine(directory, name);
                await VerifyFileAsync(path, assets[name], cancellationToken);
                locks.Add(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.RandomAccess));
            }
            return new ProtectedRuntime(directory, locks);
        }
        catch
        {
            foreach (var handle in locks) handle.Dispose();
            throw;
        }
    }

    internal static string ComputeBundleDigest(IReadOnlyDictionary<string, byte[]> assets)
    {
        using var aggregate = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> nameLength = stackalloc byte[sizeof(int)];
        foreach (var (name, content) in assets.OrderBy(static pair => pair.Key, StringComparer.Ordinal))
        {
            var nameBytes = Encoding.UTF8.GetBytes(name);
            nameLength[0] = (byte)nameBytes.Length;
            nameLength[1] = (byte)(nameBytes.Length >> 8);
            nameLength[2] = (byte)(nameBytes.Length >> 16);
            nameLength[3] = (byte)(nameBytes.Length >> 24);
            aggregate.AppendData(nameLength);
            aggregate.AppendData(nameBytes);
            aggregate.AppendData(SHA256.HashData(content));
        }
        return Convert.ToHexString(aggregate.GetHashAndReset());
    }

    internal static bool MatchesSha256(ReadOnlySpan<byte> content, string expectedHex)
    {
        byte[] expected;
        try { expected = Convert.FromHexString(expectedHex); }
        catch (FormatException) { return false; }
        if (expected.Length != SHA256.HashSizeInBytes) return false;
        return CryptographicOperations.FixedTimeEquals(SHA256.HashData(content), expected);
    }

    public void Dispose()
    {
        foreach (var handle in _locks) handle.Dispose();
        _locks.Clear();
    }

    private static async Task<Dictionary<string, byte[]>> ReadAssetsAsync(Assembly assembly, CancellationToken cancellationToken)
    {
        var names = new[] { "ClashLensCore.exe", "WinDivert.dll", "WinDivert64.sys", "WinDivert-LICENSE.txt" };
        var assets = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (var name in names)
        {
            await using var resource = assembly.GetManifestResourceStream(name)
                ?? throw new InvalidOperationException($"内嵌资源 {name} 缺失，请重新安装 ClashLens。");
            using var content = new MemoryStream();
            await resource.CopyToAsync(content, cancellationToken);
            assets.Add(name, content.ToArray());
        }
        return assets;
    }

    [SupportedOSPlatform("windows")]
    private static void EnsureSecureDirectory(string trustedRoot, string directory)
    {
        RejectReparseComponents(directory);
        if (!IsWithin(trustedRoot, directory))
            throw new InvalidOperationException("监控运行时目录必须位于 Program Files 下。");

        if (!System.IO.Directory.Exists(directory))
        {
            try
            {
                new DirectoryInfo(directory).Create(CreateProtectedDirectorySecurity());
            }
            catch (IOException) when (System.IO.Directory.Exists(directory))
            {
                // A concurrent elevated instance may have created this exact directory.
            }
        }

        RejectReparseComponents(directory);
        ValidateSecureDirectory(directory);
    }

    private static bool IsWithin(string root, string path)
    {
        var relative = Path.GetRelativePath(root, path);
        return relative != "." && relative != ".." && !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal)
            && !Path.IsPathRooted(relative);
    }

    [SupportedOSPlatform("windows")]
    private static void RejectReparseComponents(string path)
    {
        var fullPath = Path.GetFullPath(path);
        var root = Path.GetPathRoot(fullPath) ?? throw new InvalidOperationException("运行时路径没有有效卷根目录。");
        var current = root;
        foreach (var component in fullPath[root.Length..].Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, component);
            FileAttributes attributes;
            try { attributes = File.GetAttributes(current); }
            catch (FileNotFoundException) { break; }
            catch (DirectoryNotFoundException) { break; }
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException($"拒绝使用 reparse point 运行时路径：{current}");
            if ((attributes & FileAttributes.Directory) == 0)
                throw new InvalidOperationException($"运行时路径组件不是目录：{current}");
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ValidateSecureDirectory(string path)
    {
        if (!System.IO.Directory.Exists(path))
            throw new DirectoryNotFoundException($"受保护目录不存在：{path}");
        var attributes = File.GetAttributes(path);
        if ((attributes & FileAttributes.ReparsePoint) != 0 || (attributes & FileAttributes.Directory) == 0)
            throw new InvalidOperationException($"拒绝使用 reparse point 或非目录运行时路径：{path}");
        ValidateSecureAccessControl(path, new DirectoryInfo(path).GetAccessControl());
    }

    [SupportedOSPlatform("windows")]
    private static void ValidateSecureFile(string path)
    {
        var attributes = File.GetAttributes(path);
        if ((attributes & FileAttributes.ReparsePoint) != 0 || (attributes & FileAttributes.Directory) != 0)
            throw new InvalidOperationException($"拒绝使用 reparse point 或非普通文件运行时资源：{path}");
        ValidateSecureAccessControl(path, new FileInfo(path).GetAccessControl());
    }

    [SupportedOSPlatform("windows")]
    private static void ValidateSecureAccessControl(string path, FileSystemSecurity security)
    {
        if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !IsTrustedWriter(owner))
            throw new UnauthorizedAccessException($"运行时路径所有者不受信任：{path}");

        foreach (AuthorizationRule rawRule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            var rule = (FileSystemAccessRule)rawRule;
            if (rule.AccessControlType != AccessControlType.Allow || (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0)
                continue;
            if ((rule.FileSystemRights & WriteRights) != 0 && !IsTrustedWriter((SecurityIdentifier)rule.IdentityReference))
                throw new UnauthorizedAccessException($"运行时路径允许非管理员修改：{path}");
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool IsTrustedWriter(SecurityIdentifier sid) => sid == AdministratorsSid || sid == SystemSid || sid == TrustedInstallerSid;

    [SupportedOSPlatform("windows")]
    private static DirectorySecurity CreateProtectedDirectorySecurity()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(AdministratorsSid);
        var inherited = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(AdministratorsSid, FileSystemRights.FullControl, inherited, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, inherited, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(TrustedInstallerSid, FileSystemRights.FullControl, inherited, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, inherited, PropagationFlags.None, AccessControlType.Allow));
        return security;
    }

    [SupportedOSPlatform("windows")]
    private static async Task EnsureVerifiedFileAsync(string directory, string name, byte[] content, CancellationToken cancellationToken)
    {
        var destination = Path.Combine(directory, name);
        if (EntryExists(destination))
        {
            await VerifyFileAsync(destination, content, cancellationToken);
            return;
        }

        var temporary = Path.Combine(directory, $".{name}.{Guid.NewGuid():N}.tmp");
        try
        {
            RejectReparseComponents(directory);
            ValidateSecureDirectory(directory);
            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await output.WriteAsync(content, cancellationToken);
                await output.FlushAsync(cancellationToken);
                output.Flush(flushToDisk: true);
            }

            // A file's default owner can be the administrator's individual account.
            // Stamp the protected group explicitly before accepting the file.
            SetTrustedFileOwner(temporary);
            await VerifyFileAsync(temporary, content, cancellationToken);
            try { File.Move(temporary, destination, overwrite: false); }
            catch (IOException) when (EntryExists(destination))
            {
                await VerifyFileAsync(destination, content, cancellationToken);
            }
            await VerifyFileAsync(destination, content, cancellationToken);
        }
        finally
        {
            try { File.Delete(temporary); }
            catch (FileNotFoundException) { }
        }
    }

    private static bool EntryExists(string path)
    {
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    [SupportedOSPlatform("windows")]
    private static async Task VerifyFileAsync(string path, byte[] expected, CancellationToken cancellationToken)
    {
        ValidateSecureFile(path);
        var actual = await File.ReadAllBytesAsync(path, cancellationToken);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(actual), SHA256.HashData(expected)))
            throw new InvalidDataException($"运行时资源完整性校验失败：{Path.GetFileName(path)}。请由管理员清理对应的 ClashLens 运行时目录后重试。");
    }

    [SupportedOSPlatform("windows")]
    private static void SetTrustedFileOwner(string path)
    {
        var file = new FileInfo(path);
        var security = file.GetAccessControl();
        security.SetOwner(AdministratorsSid);
        file.SetAccessControl(security);
    }
}
