use firetunnel_rust::{Engine, PROTOCOLS, PROXY, Profile, Session, Status, TLS};
use std::cell::RefCell;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Gdi::{COLOR_WINDOW, DEFAULT_GUI_FONT, GetStockObject};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const MODE: usize = 10;
const START: usize = 11;
const STOP: usize = 12;
const TIMER: usize = 1;

struct Ui {
    mode: HWND,
    endpoint: HWND,
    hostname: HWND,
    user: HWND,
    pass: HWND,
    sni: HWND,
    tls: HWND,
    protocol: HWND,
    key: HWND,
    certificate: HWND,
    start: HWND,
    stop: HWND,
    status: HWND,
    session: Option<Session>,
}

thread_local! { static UI: RefCell<Option<Ui>> = const { RefCell::new(None) }; }

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn say(h: HWND, value: &str) {
    unsafe {
        SetWindowTextW(h, wide(value).as_ptr());
    }
}

fn read(h: HWND) -> String {
    let len = unsafe { GetWindowTextLengthW(h) }.clamp(0, 2048);
    let mut buf = vec![0; len as usize + 1];
    let actual = unsafe { GetWindowTextW(h, buf.as_mut_ptr(), len + 1) }.max(0);
    String::from_utf16_lossy(&buf[..actual as usize])
}

fn widget(parent: HWND, class: &str, text: &str, style: u32, bounds: [i32; 4], id: usize) -> HWND {
    let [x, y, w, h] = bounds;
    unsafe {
        let handle = CreateWindowExW(
            if class == "EDIT" { WS_EX_CLIENTEDGE } else { 0 },
            wide(class).as_ptr(),
            wide(text).as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            x,
            y,
            w,
            h,
            parent,
            id as HMENU,
            GetModuleHandleW(null()),
            null(),
        );
        if !handle.is_null() {
            SendMessageW(
                handle,
                WM_SETFONT,
                GetStockObject(DEFAULT_GUI_FONT) as usize,
                1,
            );
            if class == "EDIT" {
                SendMessageW(handle, 0x00C5 /* EM_SETLIMITTEXT */, 1024, 0);
            }
        }
        handle
    }
}

fn label(h: HWND, s: &str, y: i32) {
    widget(h, "STATIC", s, 0, [22, y + 4, 128, 22], 0);
}

fn edit(h: HWND, label_text: &str, y: i32, secret: bool) -> HWND {
    label(h, label_text, y);
    widget(
        h,
        "EDIT",
        "",
        WS_TABSTOP | ES_AUTOHSCROLL as u32 | if secret { ES_PASSWORD as u32 } else { 0 },
        [156, y, 330, 24],
        0,
    )
}

fn combo(h: HWND, label_text: &str, y: i32, id: usize, choices: &[&str]) -> HWND {
    label(h, label_text, y);
    let item = widget(
        h,
        "COMBOBOX",
        "",
        WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
        [156, y, 330, 180],
        id,
    );
    unsafe {
        for option in choices {
            SendMessageW(item, CB_ADDSTRING, 0, wide(option).as_ptr() as isize);
        }
        SendMessageW(item, CB_SETCURSEL, 0, 0);
    }
    item
}

fn choice(h: HWND) -> usize {
    unsafe { SendMessageW(h, CB_GETCURSEL, 0, 0).max(0) as usize }
}

impl Ui {
    fn build(h: HWND) -> Self {
        widget(
            h,
            "STATIC",
            "FireTunnel  /  Лёгкий клиент для Windows",
            0,
            [22, 16, 464, 24],
            0,
        );
        widget(
            h,
            "STATIC",
            "SOCKS5: 127.0.0.1:1081. Маршруты Windows не меняются.",
            0,
            [22, 41, 464, 24],
            0,
        );
        let ui = Self {
            mode: combo(
                h,
                "Протокол",
                78,
                MODE,
                &["TrustTunnel", "OpenFlux Direct TCP"],
            ),
            endpoint: edit(h, "Адрес и порт", 114, false),
            hostname: edit(h, "Домен сертификата", 148, false),
            user: edit(h, "Имя пользователя", 182, false),
            pass: edit(h, "Пароль", 216, true),
            sni: edit(h, "Свой SNI", 250, false),
            tls: combo(h, "Отпечаток TLS", 284, 0, TLS),
            protocol: combo(h, "Транспорт TrustTunnel", 318, 0, PROTOCOLS),
            key: edit(h, "Ключ OpenFlux", 386, true),
            certificate: edit(h, "Сертификат PEM", 352, false),
            start: widget(
                h,
                "BUTTON",
                "Подключить",
                WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
                [156, 429, 155, 32],
                START,
            ),
            stop: widget(
                h,
                "BUTTON",
                "Отключить",
                WS_TABSTOP,
                [325, 429, 161, 32],
                STOP,
            ),
            status: widget(h, "STATIC", "", 0, [22, 477, 464, 56], 0),
            session: None,
        };
        ui.refresh(true);
        ui
    }
    fn engine(&self) -> Engine {
        if choice(self.mode) == 1 {
            Engine::Flux
        } else {
            Engine::Trust
        }
    }
    fn hint(&self) {
        say(
            self.status,
            if self.engine() == Engine::Trust {
                "IP:порт, домен сертификата и учётные данные. SNI можно оставить пустым."
            } else {
                "Адрес OpenFlux и ключ из 64 hex-символов. SNI и отпечаток TLS тут не используются."
            },
        );
    }
    fn refresh(&self, hint: bool) {
        let idle = self.session.is_none();
        let trust = self.engine() == Engine::Trust;
        unsafe {
            for c in [self.mode, self.endpoint, self.start] {
                EnableWindow(c, idle.into());
            }
            for c in [
                self.hostname,
                self.user,
                self.pass,
                self.sni,
                self.tls,
                self.protocol,
                self.certificate,
            ] {
                EnableWindow(c, (idle && trust).into());
            }
            EnableWindow(self.key, (idle && !trust).into());
            EnableWindow(self.stop, (!idle).into());
        }
        if hint {
            self.hint();
        }
    }
    fn connect(&mut self, h: HWND) {
        if self.session.is_some() {
            return;
        }
        let engine = self.engine();
        let endpoint = read(self.endpoint);
        let hostname = read(self.hostname);
        let login = read(self.user);
        let password = read(self.pass);
        let sni = read(self.sni);
        let key = read(self.key);
        let pem_path = read(self.certificate);
        let certificate = if engine == Engine::Trust && !pem_path.trim().is_empty() {
            use std::io::Read;
            let file = std::fs::File::open(pem_path.trim());
            match file.and_then(|f| {
                let mut pem = String::new();
                f.take(65537).read_to_string(&mut pem)?;
                Ok(pem)
            }) {
                Ok(pem) if !pem.trim().is_empty() => pem,
                _ => {
                    say(self.status, "Не удалось прочитать файл PEM.");
                    return;
                }
            }
        } else {
            String::new()
        };
        let p = Profile {
            engine,
            endpoint: endpoint.trim(),
            hostname: hostname.trim(),
            login: &login,
            password: &password,
            sni: sni.trim(),
            tls: TLS[choice(self.tls)],
            protocol: PROTOCOLS[choice(self.protocol)],
            key: key.trim(),
            certificate: &certificate,
        };
        let res = std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(|dir| dir.join("engines")))
            .ok_or("Не найдена папка клиента.".to_owned())
            .and_then(|engines| Session::start(&p, &engines, PROXY));
        match res {
            Ok(session) => {
                self.session = Some(session);
                say(self.pass, "");
                say(self.key, "");
                self.refresh(false);
                say(self.status, "Запускается локальный прокси…");
                if unsafe { SetTimer(h, TIMER, 240, None) } == 0 {
                    self.disconnect(h, "Не удалось запустить проверку прокси.");
                }
            }
            Err(msg) => say(self.status, &msg),
        }
    }
    fn disconnect(&mut self, h: HWND, message: &str) {
        unsafe {
            KillTimer(h, TIMER);
        }
        self.session = None;
        self.refresh(false);
        say(self.status, message);
    }
    fn poll(&mut self, h: HWND) {
        if let Some(session) = self.session.as_mut() {
            match session.status() {
                Status::Starting => (),
                Status::FluxReady => say(
                    self.status,
                    "OpenFlux подтвердил ключ. SOCKS5 готов: 127.0.0.1:1081.",
                ),
                Status::TrustReady => say(
                    self.status,
                    "SOCKS5 TrustTunnel запущен. Для проверки сервера открой сайт через прокси.",
                ),
                Status::Stopped => self.disconnect(
                    h,
                    "Движок остановился. Проверь адрес, порт и настройки сервера.",
                ),
                Status::TimedOut => self.disconnect(
                    h,
                    "Прокси не запустился за 25 секунд. Проверь адрес и ключ.",
                ),
            }
        }
    }
}

unsafe extern "system" fn wnd(h: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        WM_CREATE => {
            UI.with_borrow_mut(|u| *u = Some(Ui::build(h)));
            0
        }
        WM_COMMAND => {
            let code = (w >> 16) & 0xffff;
            if !matches!((w & 0xffff, code), (MODE, 1) | (START, 0) | (STOP, 0)) {
                return 0;
            }
            UI.with_borrow_mut(|u| {
                if let Some(ui) = u.as_mut() {
                    match (w & 0xffff, code) {
                        (MODE, 1) => ui.refresh(true), // CBN_SELCHANGE
                        (START, 0) => ui.connect(h),   // BN_CLICKED
                        (STOP, 0) => ui.disconnect(h, "Прокси отключён."),
                        _ => (),
                    }
                }
            });
            0
        }
        WM_TIMER if w == TIMER => {
            UI.with_borrow_mut(|u| {
                if let Some(ui) = u.as_mut() {
                    ui.poll(h)
                }
            });
            0
        }
        WM_DESTROY => {
            UI.with_borrow_mut(|u| *u = None);
            unsafe {
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(h, msg, w, l) },
    }
}

pub fn run() {
    unsafe {
        let name = wide("FireTunnelRust");
        let instance = GetModuleHandleW(null());
        let styles = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd),
            hInstance: instance,
            lpszClassName: name.as_ptr(),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: (COLOR_WINDOW + 1) as _,
            ..Default::default()
        };
        if RegisterClassW(&wc) == 0 {
            std::process::exit(2);
        }
        let mut size = RECT {
            left: 0,
            top: 0,
            right: 510,
            bottom: 549,
        };
        AdjustWindowRect(&mut size, styles, 0);
        let h = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            name.as_ptr(),
            wide("FireTunnel Rust").as_ptr(),
            styles,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            size.right - size.left,
            size.bottom - size.top,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if h.is_null() {
            std::process::exit(3);
        }
        if std::env::args_os()
            .nth(1)
            .is_some_and(|s| s == "--smoke-test")
        {
            let ok = UI.with_borrow(|u| {
                u.as_ref().is_some_and(|u| {
                    !u.mode.is_null()
                        && !u.status.is_null()
                        && !u.start.is_null()
                        && !u.key.is_null()
                        && SendMessageW(u.mode, CB_GETCOUNT, 0, 0) == 2
                        && SendMessageW(u.tls, CB_GETCOUNT, 0, 0) == TLS.len() as isize
                })
            });
            DestroyWindow(h);
            std::process::exit(if ok { 0 } else { 4 });
        }
        ShowWindow(h, SW_SHOW);
        if let Some(mode) = UI.with_borrow(|u| u.as_ref().map(|u| u.mode)) {
            SetFocus(mode);
        }
        let mut msg = MSG::default();
        loop {
            let code = GetMessageW(&mut msg, null_mut(), 0, 0);
            if code < 0 {
                DestroyWindow(h);
                std::process::exit(5);
            }
            if code == 0 {
                break;
            }
            if IsDialogMessageW(h, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}
