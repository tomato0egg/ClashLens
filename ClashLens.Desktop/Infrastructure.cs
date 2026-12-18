using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Windows.Media;
using System.ComponentModel;
using ClashLens.Desktop.Core;

namespace ClashLens.Desktop;

internal sealed class CoreProcess : IDisposable
{
    private Process? _process;
    private ProtectedRuntime? _runtime;
    private readonly StringBuilder _errors = new();
    private readonly object _errorLock = new();
    public CoreHandshake? Handshake { get; private set; }

    public async Task<CoreHandshake> StartAsync(bool demo, CancellationToken cancellationToken)
    {
        var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "1.0.0";
        _runtime = await ProtectedRuntime.PrepareAsync(Assembly.GetExecutingAssembly(), version, cancellationToken);
        var directory = _runtime.DirectoryPath;
        var corePath = _runtime.CorePath;

        var startInfo = new ProcessStartInfo(corePath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = directory
        };
        startInfo.ArgumentList.Add("-desktop");
        if (demo) startInfo.ArgumentList.Add("-demo");

        _process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };
        _process.ErrorDataReceived += (_, args) =>
        {
            if (args.Data is null) return;
            lock (_errorLock) _errors.AppendLine(args.Data);
        };
        if (!_process.Start()) throw new InvalidOperationException("监控核心没有启动。");
        _process.BeginErrorReadLine();

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(12));
            var line = await _process.StandardOutput.ReadLineAsync(timeout.Token);
            if (string.IsNullOrWhiteSpace(line)) throw new InvalidOperationException("监控核心没有返回本机会话。" + GetErrorText());
            var handshake = JsonSerializer.Deserialize<CoreHandshake>(line, JsonOptions)
                ?? throw new InvalidOperationException("监控核心返回的本机会话无效。");
            ValidateHandshake(handshake);
            Handshake = handshake;
            return handshake;
        }
        catch
        {
            Stop();
            throw;
        }
    }

    public void Stop()
    {
        if (_process is not null)
        {
            try
            {
                if (!_process.HasExited) _process.Kill(entireProcessTree: true);
                _process.WaitForExit(2000);
            }
            catch (InvalidOperationException) { }
            catch (System.ComponentModel.Win32Exception) { }
            _process.Dispose();
            _process = null;
        }
        _runtime?.Dispose();
        _runtime = null;
    }

    public void Dispose() => Stop();

    private string GetErrorText()
    {
        lock (_errorLock) return _errors.ToString();
    }

    private static void ValidateHandshake(CoreHandshake handshake)
    {
        if (string.IsNullOrWhiteSpace(handshake.Token) || !Uri.TryCreate(handshake.Endpoint, UriKind.Absolute, out var uri)
            || uri.Scheme is not ("http" or "https") || !IsLoopback(uri.Host))
            throw new InvalidOperationException("监控核心没有绑定到本机安全地址。");
    }

    private static bool IsLoopback(string host) => IPAddress.TryParse(host, out var address)
        ? IPAddress.IsLoopback(address)
        : host.Equals("localhost", StringComparison.OrdinalIgnoreCase);

    internal static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true
    };
}

internal sealed class CoreHandshake
{
    public string Endpoint { get; set; } = "";
    public string Token { get; set; } = "";
}

internal sealed class MonitorApi : IDisposable
{
    private readonly HttpClient _client;
    private readonly string _token;

    public MonitorApi(CoreHandshake handshake)
    {
        _token = handshake.Token;
        _client = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
        {
            BaseAddress = new Uri(handshake.Endpoint.TrimEnd('/') + "/"),
            Timeout = TimeSpan.FromSeconds(4)
        };
    }

    public async Task ConnectAsync(string endpoint, string secret, CancellationToken cancellationToken)
    {
        if (!Uri.TryCreate(endpoint.Contains("://", StringComparison.Ordinal) ? endpoint : "http://" + endpoint, UriKind.Absolute, out var uri)
            || uri.Scheme is not ("http" or "https") || !IsLoopback(uri.Host)
            || uri.UserInfo.Length > 0 || uri.Query.Length > 0 || uri.Fragment.Length > 0 || uri.AbsolutePath is not ("" or "/"))
            throw new InvalidOperationException("只允许填写本机 Clash 控制器地址，例如 http://127.0.0.1:9097。");

        using var request = new HttpRequestMessage(HttpMethod.Post, "api/connect");
        request.Headers.TryAddWithoutValidation("X-ClashLens-Token", _token);
        request.Content = JsonContent.Create(new { endpoint = uri.ToString().TrimEnd('/'), secret });
        using var response = await _client.SendAsync(request, cancellationToken);
        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            try
            {
                using var document = JsonDocument.Parse(body);
                if (document.RootElement.TryGetProperty("error", out var error)) throw new InvalidOperationException(error.GetString());
            }
            catch (JsonException) { }
            throw new InvalidOperationException($"连接失败（HTTP {(int)response.StatusCode}）。");
        }
    }

    public async Task<ViewSnapshot> SnapshotAsync(CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "api/snapshot");
        request.Headers.TryAddWithoutValidation("X-ClashLens-Token", _token);
        using var response = await _client.SendAsync(request, cancellationToken);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<ViewSnapshot>(CoreProcess.JsonOptions, cancellationToken)
            ?? throw new InvalidOperationException("监控核心返回了空数据。");
    }

    public async Task RescanAsync(CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "api/rescan");
        request.Headers.TryAddWithoutValidation("X-ClashLens-Token", _token);
        using var response = await _client.SendAsync(request, cancellationToken);
        response.EnsureSuccessStatusCode();
    }

    public void Dispose() => _client.Dispose();

    private static bool IsLoopback(string host) => IPAddress.TryParse(host, out var address)
        ? IPAddress.IsLoopback(address)
        : host.Equals("localhost", StringComparison.OrdinalIgnoreCase);
}

internal sealed class UserPreferences
{
    public string Endpoint { get; set; } = "";
    public int RefreshSeconds { get; set; } = 5;
    public string ThemeId { get; set; } = "mist-blue";
    public List<NetworkTestTarget> CustomNetworkTargets { get; set; } = [];
    public Dictionary<string, RoutePolicy> Policies { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

internal static class PreferencesStore
{
    private static readonly string SettingsPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClashLens", "settings.json");

    public static UserPreferences Load()
    {
        try
        {
            if (!File.Exists(SettingsPath)) return new UserPreferences();
            return JsonSerializer.Deserialize<UserPreferences>(File.ReadAllText(SettingsPath), CoreProcess.JsonOptions) ?? new UserPreferences();
        }
        catch (IOException) { return new UserPreferences(); }
        catch (JsonException) { return new UserPreferences(); }
    }

    public static void Save(UserPreferences preferences)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(SettingsPath)!);
        var temporary = SettingsPath + ".tmp";
        File.WriteAllText(temporary, JsonSerializer.Serialize(preferences, CoreProcess.JsonOptions), Encoding.UTF8);
        File.Move(temporary, SettingsPath, overwrite: true);
    }
}

public sealed class AppNavigationItem : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    public required AppSummary Summary { get; set; }
    public required string HealthLevel { get; set; }
    public required string HealthLabel { get; set; }
    public string Name => ApplicationCatalog.Resolve(Summary.Name, Summary.Path)?.Name ?? ApplicationNames.Get(Summary.Path, Summary.Name);
    public string Path => Summary.Path;
    public int ConnectionCount => Summary.Rows.Count;
    public string Initial => string.IsNullOrWhiteSpace(Name) ? "?" : Name[..1].ToUpperInvariant();
    public string DisplayName => Name;
    public string CatalogDescription => string.Join("\n", new[]
    {
        ApplicationCatalog.Resolve(Summary.Name, Summary.Path)?.Category,
        Summary.Name,
        Summary.Path
    }.Where(static part => !string.IsNullOrWhiteSpace(part)));
    public ImageSource? IconSource => ApplicationIcons.Get(Path);
    public string Detail => $"{Summary.ActiveCount} 条连接 · {Summary.Rows.Select(static row => row.Pid).Where(static pid => pid > 0).Distinct().Count()} 个进程";

    public void UpdateFrom(AppNavigationItem source)
    {
        Summary = source.Summary;
        HealthLevel = source.HealthLevel;
        HealthLabel = source.HealthLabel;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
    }
}
