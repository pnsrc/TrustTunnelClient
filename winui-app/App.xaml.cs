using Microsoft.UI.Xaml;

namespace FireTunnel.WinUI;

public partial class App : Application
{
    private MainWindow? _window;

    public App()
    {
        Trace("App constructor");
        UnhandledException += (_, args) => Trace($"XAML unhandled: {args.Exception}");
        try { InitializeComponent(); }
        catch (Exception ex) { Trace($"App resources: {ex}"); throw; }
        Trace("App resources initialized");
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        Trace("OnLaunched called");
        try
        {
            _window = new MainWindow();
            _window.Activate();
            Trace("Window activated");
        }
        catch (Exception ex)
        {
            Trace($"Window creation: {ex}");
            if (Environment.GetEnvironmentVariable("FIRETUNNEL_CI_TRACE") is not null)
                Environment.Exit(43);
            throw;
        }
    }

    internal static void Trace(string message)
    {
        var path = Environment.GetEnvironmentVariable("FIRETUNNEL_CI_TRACE");
        if (!string.IsNullOrEmpty(path))
        {
            try { File.AppendAllText(path, $"{DateTime.UtcNow:O} {message}{Environment.NewLine}"); }
            catch (IOException) { }
        }
    }
}
