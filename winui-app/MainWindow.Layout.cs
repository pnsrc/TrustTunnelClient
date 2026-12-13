using System.Diagnostics;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.UI;

namespace FireTunnel.WinUI;

public sealed partial class MainWindow
{
    private Entry? _chosen;
    private Entry? _activeManaged;
    private bool _dashboardReady;
    private bool _managedStarting;
    private bool _detailOpen;
    private double _layoutWidth = 1110;
    private double? _testLayoutWidth;
    private long _ticks;
    private string _lastProbe = "";
    private string _probedEndpoint = "";
    private bool _probeBusy;
    private string _listSignature = "\0";
    private readonly Queue<string> _history = new();
    private readonly Stopwatch _session = new();
    private int _logged = int.MinValue;

    private void ApplyLayout(double? testWidth = null)
    {
        if (testWidth != null) _testLayoutWidth = testWidth;
        if (_testLayoutWidth is double test) _layoutWidth = test;
        else if (Shell.ActualWidth > 0) _layoutWidth = Shell.ActualWidth;
        bool narrow = _layoutWidth < 760;
        ProfilePane.Visibility = !narrow || !_detailOpen ? Visibility.Visible : Visibility.Collapsed;
        DetailPane.Visibility = !narrow || _detailOpen ? Visibility.Visible : Visibility.Collapsed;
        ProfileColumn.Width = narrow ? new GridLength(0) : new GridLength(290);
        Grid.SetColumnSpan(ProfilePane, narrow ? 2 : 1);
        BackButton.Visibility = narrow ? Visibility.Visible : Visibility.Collapsed;
    }

    private void BackToProfiles(object sender, RoutedEventArgs args)
    {
        _detailOpen = false;
        ApplyLayout();
    }

    private void ShowProfile(Entry? item)
    {
        int state = TryCore(Native.Status);
        if ((_managedStarting || state is 1 or 2 or 3) && item?.Id != _chosen?.Id)
        {
            _detailOpen = true;
            ApplyLayout();
            return;
        }
        _chosen = item;
        ManualProfile.Visibility = item is null ? Visibility.Visible : Visibility.Collapsed;
        ManagedProfile.Visibility = item is null ? Visibility.Collapsed : Visibility.Visible;
        ManagedName.Text = item?.Name ?? "";
        ManagedHost.Text = item?.Host ?? "";
        ProxyHint.Text = item is null ? (IsTrust ? "TCP · DNS через сервер · не системный VPN." : "TCP / IPv4 · Системный VPN не включается.") : "TrustTunnel · TCP через SOCKS5 · не системный VPN.";
        _detailOpen = true;
        _validationHint = false;
        _previous = int.MinValue;
        ReadStatus();
        ApplyLayout();
    }

    private void RefreshSidebar()
    {
        if (ProfileRows is null) return;
        EnrollmentView? dashboard = null;
        if (_dashboardReady)
        {
            try { dashboard = JsonSerializer.Deserialize<EnrollmentView>(ReadEnrollment()); }
            catch (JsonException) { }
        }
        if (_managedStarting && dashboard is {Busy: false})
        {
            bool hasTunnel = TryCore(Native.Status) is 1 or 2 or 3;
            if (hasTunnel || dashboard.Note != _pendingNote || _pending.Elapsed > TimeSpan.FromSeconds(18))
            {
                _managedStarting = false;
                _pending.Stop();
                _previous = int.MinValue;
                if (!hasTunnel)
                {
                    _activeManaged = null;
                    Render(TryCore(Native.Status));
                    if (!string.IsNullOrEmpty(dashboard.Note)) StateHint.Text = dashboard.Note;
                }
                else ReadStatus();
            }
        }
        var entries = dashboard?.Profiles ?? [];
        // Temporarily unreadable snapshot is not a revocation. Keep the last list.
        if (_dashboardReady && dashboard is null) return;
        if (_chosen is Entry chosen && entries.All(x => x.Id != chosen.Id)
            && !_managedStarting && TryCore(Native.Status) <= 0)
        {
            ShowProfile(null);
            return;
        }
        string timing = _probeBusy ? " · проверка…" :
            _probedEndpoint.Length > 0 && _probedEndpoint == Endpoint.Text.Trim() ? " · " + _lastProbe : "";
        var signature = string.Join("\n", entries.Select(x => x.Label + x.Id)) +
                        $"/{_previous}/{_chosen?.Id}/{_activeManaged?.Id}/{_managedStarting}/{IsTrust}/{timing}";
        if (signature == _listSignature) return;
        _listSignature = signature;

        ProfileRows.Children.Clear();
        void Add(string label, string hint, bool selected, int state, Action action)
        {
            var line = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 9 };
            line.Children.Add(new Ellipse { Width = 7, Height = 7,
                Fill = new SolidColorBrush(Tone(state)), VerticalAlignment = VerticalAlignment.Center });
            var captions = new StackPanel { Spacing = 2, MaxWidth = _layoutWidth >= 760 ? 196 : 230 };
            captions.Children.Add(new TextBlock { Text = label, FontSize = 13, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis });
            captions.Children.Add(new TextBlock { Text = hint, FontSize = 11, Foreground = new SolidColorBrush(Color.FromArgb(255, 161, 161, 170)), TextTrimming = TextTrimming.CharacterEllipsis });
            line.Children.Add(captions);
            var button = new Button { Content = line, HorizontalAlignment = HorizontalAlignment.Stretch,
                Padding = new Thickness(10, 8, 10, 8), CornerRadius = new CornerRadius(8),
                Background = new SolidColorBrush(selected ? Color.FromArgb(120, 47, 47, 55) : Color.FromArgb(0, 0, 0, 0)),
                BorderThickness = new Thickness(selected ? 1 : 0) };
            ToolTipService.SetToolTip(button, label + "\n" + hint);
            button.Click += (_, _) => action();
            ProfileRows.Children.Add(button);
        }
        Add("Ручной профиль", (ProtocolChoice.SelectedIndex == 1 ? "TrustTunnel · HTTP/2" : "OpenFlux Direct") + timing,
            _chosen is null, _activeManaged is null && _previous > 0 ? _previous : 0, () => ShowProfile(null));
        foreach (var e in entries)
            Add(string.IsNullOrWhiteSpace(e.Name) ? "Подписка FireTunnel" : e.Name, e.Host, _chosen?.Id == e.Id,
                _activeManaged?.Id == e.Id && _previous > 0 ? _previous : _activeManaged?.Id == e.Id && _managedStarting ? 1 : 0,
                () => ShowProfile(e));
    }

    private async void MeasureLatency(object sender, RoutedEventArgs args)
    {
        if (_probeBusy) return;
        string target = Endpoint.Text.Trim();
        string host = EndpointHost(target);
        int colon = target.LastIndexOf(':');
        if (colon < 1 || Uri.CheckHostName(host) == UriHostNameType.Unknown
            || !ushort.TryParse(target[(colon + 1)..], out var port) || port == 0)
        {
            await ShowPanel("Задержка TCP", "В ручном профиле сначала укажи адрес сервера и порт.");
            return;
        }

        _probeBusy = true;
        RefreshSidebar();
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            using var client = new TcpClient();
            var timer = Stopwatch.StartNew();
            await client.ConnectAsync(host, port, timeout.Token);
            _lastProbe = $"{Math.Max(1L, timer.ElapsedMilliseconds)} мс TCP";
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or ArgumentException)
        {
            _lastProbe = "нет ответа";
        }
        finally
        {
            _probedEndpoint = target;
            _probeBusy = false;
            RefreshSidebar();
        }
    }

    private readonly Stopwatch _pending = new();
    private string _pendingNote = "";
    private int StartManaged(Entry item)
    {
        if (_managedStarting || TryCore(Native.Status) > 0) return -5;
        ShowProfile(item);
        try { _pendingNote = JsonSerializer.Deserialize<EnrollmentView>(ReadEnrollment())?.Note ?? ""; }
        catch (JsonException) { _pendingNote = ""; }
        int result = TryCore(() => DashboardNative.Profile(item.Id, 2, LocalPort));
        if (result == 0)
        {
            _activeManaged = item;
            _managedStarting = true;
            _pending.Restart();
            _previous = int.MinValue;
            ReadStatus();
        }
        else StateHint.Text = result == -5 ? "Кабинет занят. Повтори через несколько секунд." : "Не удалось запустить профиль.";
        return result;
    }

    private static Color Tone(int state) => state switch
    {
        2 => Color.FromArgb(255, 52, 211, 153),
        1 or 3 => Color.FromArgb(255, 251, 191, 36),
        < 0 => Color.FromArgb(255, 248, 113, 113),
        _ => Color.FromArgb(255, 113, 113, 122)
    };

    private void ColorPower(int state)
    {
        Color tone = Tone(state);
        var brush = new SolidColorBrush(tone);
        StateDot.Fill = brush;
        StateBadge.Foreground = brush;
        ConnectButton.BorderBrush = brush;
        ButtonGlyph.Foreground = state == 0 ? new SolidColorBrush(Color.FromArgb(255, 161, 161, 170)) : brush;
        ConnectButton.Background = new SolidColorBrush(state switch
        {
            2 => Color.FromArgb(77, 16, 185, 129),
            1 or 3 => Color.FromArgb(51, 245, 158, 11),
            < 0 => Color.FromArgb(45, 239, 68, 68),
            _ => Color.FromArgb(181, 36, 36, 41)
        });
    }

    private void RecordState(int state, string title)
    {
        if (state == _logged) return;
        _logged = state;
        if (state == 2) _session.Restart();
        else _session.Stop();
        if (state <= 0 && !_managedStarting) _activeManaged = null;
        ConnectedDetails.Visibility = state == 2 ? Visibility.Visible : Visibility.Collapsed;
        if (_history.Count == 64) _history.Dequeue();
        _history.Enqueue($"{DateTime.Now:HH:mm:ss}   {title}");
        UpdateSession();
    }

    private void UpdateSession()
    {
        if (ConnectedDetails.Visibility == Visibility.Visible)
            SessionTime.Text = FormatDuration(_session.Elapsed);
    }

    private static string FormatDuration(TimeSpan time) =>
        $"{(int)time.TotalHours:D2}:{time.Minutes:D2}:{time.Seconds:D2}";

    private async Task ShowPanel(string title, string text)
    {
        if (Shell.XamlRoot is null || _dialogOpen || _dashboardDialogOpen) return;
        _dialogOpen = true;
        try
        {
            var block = new TextBlock { Text = text, IsTextSelectionEnabled = true, TextWrapping = TextWrapping.Wrap, MinWidth = 290 };
            await new ContentDialog { XamlRoot = Shell.XamlRoot, Title = title,
                Content = new ScrollViewer { Content = block, MaxHeight = 340, VerticalScrollBarVisibility = ScrollBarVisibility.Auto },
                CloseButtonText = "Закрыть" }.ShowAsync();
        }
        finally { _dialogOpen = false; }
    }

    private bool _dialogOpen;
    private async void OpenLogs(object sender, RoutedEventArgs args) =>
        await ShowPanel("Журнал сеанса", string.Join("\n", _history.Reverse()));

    private async void OpenStats(object sender, RoutedEventArgs args)
    {
        string text = _logged == 2
            ? $"Текущий сеанс: {FormatDuration(_session.Elapsed)}"
            : _session.Elapsed > TimeSpan.Zero ? $"Прошлый сеанс: {FormatDuration(_session.Elapsed)}" : "Подключений пока не было.";
        await ShowPanel("Сессия", text + "\n\nСчётчики скорости и трафика пока недоступны.");
    }

    private async void OpenConnection(object sender, RoutedEventArgs args)
    {
        string endpoint = _chosen?.Host ?? Endpoint.Text.Trim();
        if (string.IsNullOrEmpty(endpoint)) endpoint = "Не задан";
        await ShowPanel("Соединение", $"{StateTitle.Text}\nСервер: {endpoint}\nЛокальный SOCKS5: 127.0.0.1:{LocalPort}\n\nПеренаправляются только приложения, настроенные на SOCKS5.");
    }

    private async void OpenSettings(object sender, RoutedEventArgs args)
    {
        if (Shell.XamlRoot is null || _dialogOpen || _dashboardDialogOpen) return;
        _dialogOpen = true;
        try
        {
            var label = new TextBlock { Text = "Адрес, протокол и настройки TLS находятся в ручном профиле. Устройства и подписки управляются в кабинете.",
                TextWrapping = TextWrapping.Wrap };
            var dialog = new ContentDialog { XamlRoot = Shell.XamlRoot, Title = "Настройки",
                Content = label, PrimaryButtonText = "Ручной профиль", SecondaryButtonText = "Кабинет", CloseButtonText = "Закрыть",
                IsPrimaryButtonEnabled = TryCore(Native.Status) <= 0 && !_managedStarting };
            var result = await dialog.ShowAsync();
            _dialogOpen = false;
            if (result == ContentDialogResult.Primary) { ShowProfile(null); Advanced.IsExpanded = true; }
            if (result == ContentDialogResult.Secondary) OpenDashboard(sender, args);
        }
        finally { _dialogOpen = false; }
    }
}
