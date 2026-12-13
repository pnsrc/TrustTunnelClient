using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace FireTunnel.WinUI;

public sealed partial class MainWindow
{
    private static string EnrollmentPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FireTunnel", "Subscriptions");

    private sealed class Entry
    {
        public Entry() { }
        [JsonPropertyName("id")] public string Id { get; set; } = "";
        [JsonPropertyName("name")] public string Name { get; set; } = "";
        [JsonPropertyName("host")] public string Host { get; set; } = "";
        [JsonPropertyName("updated")] public long Updated { get; set; }
        public string Label => string.IsNullOrEmpty(Host) ? Name : $"{Name} · {Host}";
    }

    private sealed class EnrollmentView
    {
        public EnrollmentView() { }
        [JsonPropertyName("busy")] public bool Busy { get; set; }
        [JsonPropertyName("note")] public string Note { get; set; } = "";
        [JsonPropertyName("profiles")] public List<Entry> Profiles { get; set; } = [];
    }

    private static string ReadEnrollment()
    {
        nuint needed = DashboardNative.Status(IntPtr.Zero, 0);
        if (needed < 2 || needed > 65536) return "";
        IntPtr mem = Marshal.AllocHGlobal((int)needed);
        try
        {
            nuint result = DashboardNative.Status(mem, needed);
            return result == needed ? Marshal.PtrToStringUTF8(mem, (int)result - 1) ?? "" : "";
        }
        finally { Marshal.FreeHGlobal(mem); }
    }

    private async void OpenDashboard(object sender, RoutedEventArgs args)
    {
        if (Shell.XamlRoot is null || _dashboardDialogOpen || _dialogOpen) return;
        _dashboardDialogOpen = true;
        DashboardProfiles.IsEnabled = false;
        try
        {
            int initial = TryCore(() => DashboardNative.Init(EnrollmentPath, "FireTunnel Windows"));
            _dashboardReady = initial == 0;
            var link = new PasswordBox
            {
                Header = "Ссылка из кабинета",
                PlaceholderText = "firetunnel://enroll?url=… или HTTPS",
                PasswordRevealMode = PasswordRevealMode.Hidden,
                MaxLength = 6144
            };
            var note = new TextBlock { TextWrapping = TextWrapping.Wrap, MinHeight = 38 };
            var hint = new TextBlock
            {
                Text = "Привязка отправляет ID этой установки на сервер по указанной ссылке. Вводи ссылку из своего кабинета.",
                TextWrapping = TextWrapping.Wrap
            };
            var profiles = new ComboBox
            {
                Header = "Профили из кабинета",
                PlaceholderText = "Выбери профиль",
                DisplayMemberPath = "Label", HorizontalAlignment = HorizontalAlignment.Stretch
            };
            var attach = new Button { Content = "Привязать устройство" };
            var refresh = new Button { Content = "Обновить" };
            var forget = new Button { Content = "Удалить локально" };
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            row.Children.Add(refresh); row.Children.Add(forget);
            var contents = new StackPanel { Spacing = 10, MinWidth = 340 };
            foreach (var e in new UIElement[] { hint, link, attach, profiles, row, note }) contents.Children.Add(e);
            var dialog = new ContentDialog
            {
                XamlRoot = Shell.XamlRoot, Title = "Подписки FireTunnel",
                Content = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Content = contents },
                PrimaryButtonText = "Подключить профиль", CloseButtonText = "Закрыть",
                DefaultButton = ContentDialogButton.None
            };
            string raw = "", local = "", profileKey = "";
            bool busy = initial != 0;
            void Buttons()
            {
                bool hasProfile = profiles.SelectedItem is Entry;
                attach.IsEnabled = !busy && initial == 0;
                refresh.IsEnabled = forget.IsEnabled = !busy && hasProfile;
                dialog.IsPrimaryButtonEnabled = !busy && !_managedStarting && hasProfile && TryCore(Native.Status) <= 0;
            }
            void RenderDashboard()
            {
                if (initial != 0) { note.Text = "Не удалось запустить хранилище подписок."; Buttons(); return; }
                string next = ReadEnrollment();
                if (next.Length == 0 || next == raw) { Buttons(); return; }
                raw = next;
                EnrollmentView? state;
                try { state = JsonSerializer.Deserialize<EnrollmentView>(next); }
                catch (JsonException) { return; }
                if (state is null) return;
                busy = state.Busy;
                string rowKey = string.Join("\n", state.Profiles.Select(x => $"{x.Id}|{x.Name}|{x.Host}|{x.Updated}"));
                if (rowKey != profileKey)
                {
                    profileKey = rowKey;
                    string? selected = (profiles.SelectedItem as Entry)?.Id;
                    profiles.ItemsSource = state.Profiles;
                    profiles.SelectedItem = state.Profiles.FirstOrDefault(e => e.Id == selected) ?? state.Profiles.FirstOrDefault();
                }
                note.Text = local.Length != 0 ? local : state.Note;
                Buttons();
            }
            void Feedback(int result, string pending)
            {
                local = result switch
                {
                    0 => "",
                    -1 => "Нужна корректная ссылка HTTPS или firetunnel://enroll.",
                    -5 => "Проверка уже выполняется. Подожди немного.",
                    _ => "Хранилище или ядро недоступно."
                };
                note.Text = result == 0 ? pending : local;
            }
            profiles.SelectionChanged += (_, _) => Buttons();
            attach.Click += (_, _) =>
            {
                var value = link.Password.Trim();
                if (value.Contains('\0')) { Feedback(-1, ""); return; }
                int result = TryCore(() => DashboardNative.Add(value));
                Feedback(result, "Запрашиваю профиль из кабинета…");
                if (result == 0) { link.Password = ""; attach.IsEnabled = false; }
            };
            refresh.Click += (_, _) =>
            {
                if (profiles.SelectedItem is Entry p)
                    Feedback(TryCore(() => DashboardNative.Profile(p.Id, 0, LocalPort)), "Проверяю профиль…");
            };
            forget.Click += (_, _) =>
            {
                if (profiles.SelectedItem is Entry p)
                    Feedback(TryCore(() => DashboardNative.Profile(p.Id, 1, LocalPort)), "Удаляю локальную копию…");
            };
            dialog.PrimaryButtonClick += (_, e) =>
            {
                if (profiles.SelectedItem is not Entry p) { e.Cancel = true; return; }
                int result = StartManaged(p);
                Feedback(result, "Проверяю профиль и подключаюсь…");
                // Keep the dialog until the enrollment request reports its outcome.
                e.Cancel = true;
            };
            var timer = DispatcherQueue.CreateTimer();
            timer.Interval = TimeSpan.FromMilliseconds(240);
            timer.Tick += (_, _) =>
            {
                RenderDashboard();
                if (note.Text == "Подключаю профиль из кабинета." && TryCore(Native.Status) is 1 or 2)
                    dialog.Hide();
            };
            RenderDashboard(); timer.Start();
            try { await dialog.ShowAsync(); }
            finally { timer.Stop(); link.Password = ""; }
        }
        finally { _dashboardDialogOpen = false; DashboardProfiles.IsEnabled = true; RefreshSidebar(); }
    }

    private bool _dashboardDialogOpen;

    private static class DashboardNative
    {
        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
        [DllImport("openflux_rust.dll", EntryPoint="ft_enroll_init", CallingConvention=CallingConvention.Cdecl)]
        internal static extern int Init([MarshalAs(UnmanagedType.LPUTF8Str)] string path,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string name);

        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
        [DllImport("openflux_rust.dll", EntryPoint="ft_enroll_add", CallingConvention=CallingConvention.Cdecl)]
        internal static extern int Add([MarshalAs(UnmanagedType.LPUTF8Str)] string url);

        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
        [DllImport("openflux_rust.dll", EntryPoint="ft_enroll_profile", CallingConvention=CallingConvention.Cdecl)]
        internal static extern int Profile([MarshalAs(UnmanagedType.LPUTF8Str)] string id, int operation, ushort port);

        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]
        [DllImport("openflux_rust.dll", EntryPoint="ft_enroll_snapshot", CallingConvention=CallingConvention.Cdecl)]
        internal static extern nuint Status(IntPtr buffer, nuint capacity);
    }
}
