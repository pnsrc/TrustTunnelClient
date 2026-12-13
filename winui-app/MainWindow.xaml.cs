using System.Runtime.InteropServices;
using Microsoft.UI;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.Graphics;
using Windows.UI;

namespace FireTunnel.WinUI;

public sealed partial class MainWindow : Window
{
    private const ushort LocalPort = 1081;
    private readonly DispatcherQueueTimer _timer;
    private int _previous = int.MinValue;
    private bool _missingCore;
    private bool _validationHint;

    public MainWindow()
    {
        App.Trace("Initialize window XAML");
        InitializeComponent();
        App.Trace("Window XAML initialized");
        // Server editions, remote sessions and reduced-transparency configurations
        // can decline system materials; the painted shell remains legible.
        try
        {
            SystemBackdrop = new MicaBackdrop { Kind = Microsoft.UI.Composition.SystemBackdrops.MicaKind.BaseAlt };
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException)
        {
            App.Trace($"Mica unavailable: {ex.Message}");
        }
        try
        {
            ExtendsContentIntoTitleBar = true;
            SetTitleBar(TitleDrag);
            AppWindow.TitleBar.ButtonBackgroundColor = Colors.Transparent;
            AppWindow.TitleBar.ButtonInactiveBackgroundColor = Colors.Transparent;
            AppWindow.TitleBar.ButtonForegroundColor = Colors.White;
            AppWindow.Resize(new SizeInt32(1110, 743));
            if (AppWindow.Presenter is Microsoft.UI.Windowing.OverlappedPresenter presenter)
                presenter.IsResizable = false;
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException)
        {
            App.Trace($"Custom title bar unavailable: {ex.Message}");
            ExtendsContentIntoTitleBar = false;
        }
        App.Trace("Create state polling");

        _timer = DispatcherQueue.CreateTimer();
        _timer.Interval = TimeSpan.FromMilliseconds(150);
        _timer.Tick += (_, _) => ReadStatus();
        Closed += (_, _) =>
        {
            _timer.Stop();
            if (!_missingCore)
                TryCore(() => { Native.Stop(); return 0; });
        };
        bool smoke = Environment.GetCommandLineArgs().Contains("--smoke-test");
        if (smoke)
            Shell.Loaded += (_, _) =>
            {
                bool healthy = !_missingCore && TryCore(Native.Status) == 0;
                App.Trace($"Window loaded; native status check passed: {healthy}");
                Environment.Exit(healthy ? 0 : 42);
            };
        ReadStatus();
        _timer.Start();
    }

    private int TryCore(Func<int> invoke)
    {
        try { return invoke(); }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            _missingCore = true;
            return -9;
        }
    }

    private void ReadStatus()
    {
        if (_validationHint) return;
        int state = _missingCore ? -9 : TryCore(Native.Status);
        Render(state);
    }

    private void ToggleConnection(object sender, RoutedEventArgs args)
    {
        _validationHint = false;
        int state = TryCore(Native.Status);
        if (state is 1 or 2)
        {
            TryCore(() => { Native.Stop(); return 0; });
            ReadStatus();
            return;
        }
        if (state is 3 or -9) return;
        string endpoint = Endpoint.Text.Trim();
        string key = Secret.Password.Trim();
        if (endpoint.Length == 0 || !endpoint.Contains(':') || key.Length != 64 || !key.All(Uri.IsHexDigit))
        {
            _validationHint = true;
            _previous = int.MinValue;
            StateTitle.Text = "Проверь данные";
            StateBadge.Text = "НЕ ГОТОВО";
            StateHint.Text = "Адрес должен включать порт, а ключ — ровно 64 символа 0–9 или A–F.";
            StateDot.Fill = new SolidColorBrush(Color.FromArgb(255, 255, 188, 130));
            return;
        }
        int result = TryCore(() => Native.Start(endpoint, key, Context.Text.Trim(), LocalPort));
        if (result == 0)
        {
            Secret.Password = string.Empty;
            Render(1);
            ReadStatus();
        }
        else
        {
            Render(result == -9 ? -9 : -1);
            if (!_missingCore)
                StateHint.Text = "Запуск не принят. Проверь адрес, порт и параметры подключения.";
            _validationHint = !_missingCore;
        }
    }

    private void Render(int state)
    {
        if (state == _previous) return;
        _previous = state;
        var (label, title, detail) = state switch
        {
            1 => ("ЗАПУСК", "Подключаемся", "Ждём подтверждения ключа от сервера."),
            2 => ("ПОДКЛЮЧЕНО", "Туннель активен", "Ключ подтверждён. Приложения могут использовать SOCKS5."),
            3 => ("ОСТАНОВКА", "Отключаемся", "Закрываем туннель и локальный порт."),
            -1 => ("НЕ ГОТОВО", "Проверь данные", "Адрес, ключ или контекст не приняты."),
            -2 => ("ОШИБКА", "Порт уже занят", "Освободи 127.0.0.1:1081 и повтори подключение."),
            -3 => ("ОШИБКА", "Ключ не подтверждён", "Проверь адрес, общий ключ и контекст сервера."),
            -4 => ("ОШИБКА", "Нет соединения", "Проверь доступность сервера и повтори подключение."),
            -9 => ("ОШИБКА", "Ядро не найдено", "Распакуй архив целиком: рядом с FireTunnel.exe должна быть библиотека Rust."),
            _ => ("ОЖИДАНИЕ", "Не подключено", "Укажи параметры, чтобы открыть зашифрованный канал.")
        };
        StateBadge.Text = label;
        StateTitle.Text = title;
        StateHint.Text = detail;
        StateDot.Fill = new SolidColorBrush(state switch
        {
            2 => Color.FromArgb(255, 113, 234, 213),
            1 or 3 => Color.FromArgb(255, 137, 191, 251),
            < 0 => Color.FromArgb(255, 255, 188, 130),
            _ => Color.FromArgb(255, 176, 188, 201)
        });
        bool editable = state <= 0;
        Endpoint.IsEnabled = Secret.IsEnabled = Context.IsEnabled = editable;
        ConnectButton.IsEnabled = state is not (3 or -9);
        ButtonText.Text = state switch { 1 => "Отменить", 2 => "Отключиться", 3 => "Отключаемся…", _ => "Подключиться" };
        ButtonGlyph.Glyph = state is 1 or 2 or 3 ? "\uE71A" : "\uE768";
    }

    private async void CopyProxy(object sender, RoutedEventArgs args)
    {
        try
        {
            var data = new DataPackage();
            data.SetText($"127.0.0.1:{LocalPort}");
            Clipboard.SetContent(data);
            Clipboard.Flush();
            ToolTipService.SetToolTip(Copy, "Адрес скопирован");
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException)
        {
            ToolTipService.SetToolTip(Copy, "Не удалось записать в буфер обмена");
        }
        await Task.Delay(1800);
        ToolTipService.SetToolTip(Copy, "Скопировать адрес");
    }

    private static class Native
    {
        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
        [DllImport("openflux_rust.dll", EntryPoint = "ft_start", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int Start([MarshalAs(UnmanagedType.LPUTF8Str)] string endpoint,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string key,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string context, ushort port);

        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
        [DllImport("openflux_rust.dll", EntryPoint = "ft_stop", CallingConvention = CallingConvention.Cdecl)]
        internal static extern void Stop();

        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
        [DllImport("openflux_rust.dll", EntryPoint = "ft_status", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int Status();
    }
}
