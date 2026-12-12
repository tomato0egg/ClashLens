using System.Windows;
using System.Windows.Threading;

namespace ClashLens.Desktop;

public partial class App : Application
{
    private int _fatalErrorReported;
    private MainWindow? _window;

    public App()
    {
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.ExceptionObject is Exception error)
                SaveError(error, "CLR unhandled exception");
        };
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        try
        {
            base.OnStartup(e);
            var demo = e.Args.Any(static argument => argument.Equals("--demo", StringComparison.OrdinalIgnoreCase));
            _window = new MainWindow(demo);
            MainWindow = _window;
            _window.Show();
        }
        catch (Exception error)
        {
            ReportFatalError(error, "window startup");
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try { _window?.StopMonitoring(); }
        finally { base.OnExit(e); }
    }

    internal static string? SaveError(Exception error, string phase) => ErrorLog.Local.Write(
        error, phase, typeof(App).Assembly.GetName().Version?.ToString() ?? "unknown");

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        e.Handled = true;
        ReportFatalError(e.Exception, "UI dispatcher");
    }

    private void ReportFatalError(Exception error, string phase)
    {
        if (Interlocked.Exchange(ref _fatalErrorReported, 1) != 0) return;
        var path = SaveError(error, phase);
        var detail = path is null ? "本地错误日志写入失败。" : $"错误详情已保存到：\n{path}";
        try
        {
            _window?.StopMonitoring();
            MessageBox.Show($"ClashLens 发生错误，需要退出。\n\n{error.GetBaseException().Message}\n\n{detail}",
                "ClashLens 运行错误", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally { Shutdown(1); }
    }
}
