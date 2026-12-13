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
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException)
        {
            App.Trace($"Custom title bar unavailable: {ex.Message}");
            ExtendsContentIntoTitleBar = false;
        }
        App.Trace("Create state polling");

        _timer = DispatcherQueue.CreateTimer();
        _timer.Interval = TimeSpan.FromMilliseconds(150);
        _timer.Tick += (_, _) =>
        {
            ReadStatus();
            UpdateSession();
            if (++_ticks % 7 == 0) RefreshSidebar();
        };
        Shell.SizeChanged += (_, _) => ApplyLayout();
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
                bool healthy = !_missingCore && TryCore(Native.Status) == 0
                    && TryCore(() => Native.StartTrust("", "", "", "", "", "", LocalPort)) == -1
                    && DashboardNative.Status(IntPtr.Zero, 0) > 0 && DashboardProfiles is not null;
                // Exercise both arrangements and all public status presentations.
                ApplyLayout(650);
                healthy &= ProfilePane.Visibility == Visibility.Visible && DetailPane.Visibility == Visibility.Collapsed;
                ShowProfile(null);
                healthy &= ProfilePane.Visibility == Visibility.Collapsed && DetailPane.Visibility == Visibility.Visible;
                ApplyLayout(920);
                healthy &= ProfilePane.Visibility == Visibility.Visible && DetailPane.Visibility == Visibility.Visible;
                Render(1); healthy &= StateBadge.Text == "ЗАПУСК";
                Render(2); healthy &= ConnectedDetails.Visibility == Visibility.Visible;
                Render(0); healthy &= ConnectedDetails.Visibility == Visibility.Collapsed;
                App.Trace($"Window loaded; native status check passed: {healthy}");
                Environment.Exit(healthy ? 0 : 42);
            };
        if (Environment.GetCommandLineArgs().Contains("--trusttunnel")) ProtocolChoice.SelectedIndex = 1;
        ApplyProtocol();
        if (File.Exists(Path.Combine(EnrollmentPath, "enrollment-v1.bin")))
            _dashboardReady = TryCore(() => DashboardNative.Init(EnrollmentPath, "FireTunnel Windows")) == 0;
        RefreshSidebar();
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

    private bool IsTrust => _chosen is not null || ProtocolChoice.SelectedIndex == 1;
    private void ChangeProtocol(object sender, SelectionChangedEventArgs args)
    {
        if (TrustOptions is null || ProtocolBadge is null || ProxyHint is null) return;
        if (Secret is null || ProtocolHint is null) return;
        Secret.Password = string.Empty;
        _validationHint = false;
        _previous = int.MinValue;
        ApplyProtocol();
        if (_timer is not null) ReadStatus();
    }

    private void ApplyProtocol()
    {
        bool tt = IsTrust;
        TrustUser.Visibility = TrustOptions.Visibility = tt ? Visibility.Visible : Visibility.Collapsed;
        Context.Visibility = tt ? Visibility.Collapsed : Visibility.Visible;
        ProtocolBadge.Text = tt ? "TRUSTTUNNEL  /  HTTP/2" : "OPENFLUX  /  DIRECT";
        ProtocolHint.Text = tt ? "Введи адрес и учётные данные TrustTunnel." : "Введи адрес и общий ключ своего сервера OpenFlux.";
        Secret.Header = tt ? "Пароль" : "Общий ключ";
        Secret.PlaceholderText = tt ? "Пароль сервера" : "64 шестнадцатеричных символа";
        ProxyHint.Text = tt ? "TCP · DNS через сервер · не системный VPN." : "TCP / IPv4 · Системный VPN не включается.";
    }

    private static string EndpointHost(string endpoint)
    {
        int split = endpoint.LastIndexOf(':');
        return split > 0 ? endpoint[..split].Trim('[', ']') : "";
    }

    private static string ReadPem(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return "";
        using var input = File.OpenRead(path.Trim().Trim('"'));
        if (input.Length is <= 0 or > 65536) throw new InvalidDataException();
        var data = new byte[65537];
        int length = input.ReadAtLeast(data, data.Length, false);
        if (length is <= 0 or > 65536) throw new InvalidDataException();
        string pem = new System.Text.UTF8Encoding(false, true).GetString(data, 0, length).TrimStart('﻿');
        if (!pem.Contains("-----BEGIN CERTIFICATE-----") || pem.Contains("PRIVATE KEY") || pem.Contains('\0')) throw new InvalidDataException();
        return pem;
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
        if (state is 3 or -9 || _managedStarting) return;
        if (_chosen is Entry item)
        {
            StartManaged(item);
            return;
        }
        bool tt = IsTrust;
        string endpoint = Endpoint.Text.Trim();
        string key = tt ? Secret.Password : Secret.Password.Trim();
        string user = TrustUser.Text.Trim();
        bool validKey = tt ? key.Length > 0 && user.Length > 0 : key.Length == 64 && key.All(Uri.IsHexDigit);
        if (endpoint.Length == 0 || !endpoint.Contains(':') || !validKey)
        {
            _validationHint = true;
            _previous = int.MinValue;
            StateTitle.Text = "Проверь данные";
            StateBadge.Text = "НЕ ГОТОВО";
            StateHint.Text = tt ? "Нужны адрес с портом, имя пользователя и пароль."
                : "Адрес должен включать порт, а ключ — ровно 64 символа 0–9 или A–F.";
            ColorPower(-1);
            return;
        }
        int result;
        if (tt)
        {
            string pem;
            try { pem = ReadPem(CertPath.Text); }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException)
            {
                Render(-7);
                StateHint.Text = "Не удалось прочитать публичный PEM-сертификат (до 64 КБ).";
                _validationHint = true;
                return;
            }
            string name = string.IsNullOrWhiteSpace(CertName.Text) ? EndpointHost(endpoint) : CertName.Text.Trim();
            result = TryCore(() => Native.StartTrust(endpoint, name, SniName.Text.Trim(), user, key, pem, LocalPort));
        }
        else result = TryCore(() => Native.Start(endpoint, key, Context.Text.Trim(), LocalPort));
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
            1 => ("ЗАПУСК", "Подключаемся", IsTrust ? "Проверяем сертификат и учётные данные." : "Ждём подтверждения ключа от сервера."),
            2 => ("ПОДКЛЮЧЕНО", "Туннель активен", "Сервер подтвердил подключение. Можно использовать SOCKS5."),
            3 => ("ОСТАНОВКА", "Отключаемся", "Закрываем туннель и локальный порт."),
            -1 => ("НЕ ГОТОВО", "Проверь данные", "Адрес, ключ или контекст не приняты."),
            -2 => ("ОШИБКА", "Порт уже занят", "Освободи 127.0.0.1:1081 и повтори подключение."),
            -3 => ("ОШИБКА", "Сервер не ответил вовремя", IsTrust ? "Проверь адрес и наличие HTTP/2 на сервере." : "Проверь адрес, общий ключ и контекст сервера."),
            -6 => ("ОШИБКА", "Нет доступа", "TrustTunnel отклонил логин или пароль."),
            -7 => ("ОШИБКА", "Сбой TLS", "Проверь домен сертификата, свой SNI и доверенный CA."),
            -4 => ("ОШИБКА", "Нет соединения", "Проверь доступность сервера и повтори подключение."),
            -9 => ("ОШИБКА", "Ядро не найдено", "Распакуй архив целиком: рядом с FireTunnel.exe должна быть библиотека Rust."),
            0 when _managedStarting => ("ЗАПУСК", "Проверяем профиль", "Связываемся с кабинетом перед подключением."),
            _ when _chosen is not null => ("ОЖИДАНИЕ", "Подключиться", _chosen.Host),
            _ => ("ОЖИДАНИЕ", "Не подключено", "Укажи параметры, чтобы открыть зашифрованный канал.")
        };
        StateBadge.Text = label;
        StateTitle.Text = title;
        StateHint.Text = detail;
        ColorPower(state == 0 && _managedStarting ? 1 : state);
        bool editable = state <= 0 && !_managedStarting;
        Endpoint.IsEnabled = Secret.IsEnabled = Advanced.IsEnabled = ProtocolChoice.IsEnabled = TrustUser.IsEnabled = editable;
        ConnectButton.IsEnabled = state is not (3 or -9) && !_managedStarting;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(ConnectButton,
            state switch { 1 => "Отменить", 2 => "Отключиться", 3 => "Отключаемся", _ => "Подключиться" });
        RecordState(state, title);
        RefreshSidebar();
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
        [DllImport("openflux_rust.dll", EntryPoint = "ft_start_trusttunnel", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int StartTrust([MarshalAs(UnmanagedType.LPUTF8Str)] string endpoint,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string hostname, [MarshalAs(UnmanagedType.LPUTF8Str)] string sni,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string username, [MarshalAs(UnmanagedType.LPUTF8Str)] string password,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string pem, ushort port);

        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
        [DllImport("openflux_rust.dll", EntryPoint = "ft_stop", CallingConvention = CallingConvention.Cdecl)]
        internal static extern void Stop();

        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
        [DllImport("openflux_rust.dll", EntryPoint = "ft_status", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int Status();
    }
}
