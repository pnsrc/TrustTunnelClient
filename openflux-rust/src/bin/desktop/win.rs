use openflux_rust::{DEFAULT_CONTEXT, DEFAULT_PROXY_PORT, Tunnel};
use std::cell::RefCell;
use std::ptr::{null, null_mut};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering::Relaxed},
    mpsc::{self, Receiver},
};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Gdi::{COLOR_WINDOW, DEFAULT_GUI_FONT, GetStockObject};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use zeroize::Zeroizing;

const START: usize = 101;
const STOP: usize = 102;
const TIMER: usize = 1;
enum Event {
    Ready,
    Ended(Result<(), std::io::ErrorKind>),
}
struct Worker {
    cancel: Arc<AtomicBool>,
    inbox: Receiver<Event>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.cancel.store(true, Relaxed);
    }
}

struct Ui {
    exit: HWND,
    key: HWND,
    context: HWND,
    start: HWND,
    stop: HWND,
    status: HWND,
    worker: Option<Worker>,
}
thread_local! { static UI:RefCell<Option<Ui>>=const{RefCell::new(None)}; }

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn say(h: HWND, s: &str) {
    unsafe {
        SetWindowTextW(h, wide(s).as_ptr());
    }
}
fn read(h: HWND) -> String {
    let mut b = Zeroizing::new(vec![0u16; 1025]);
    let len = unsafe { GetWindowTextW(h, b.as_mut_ptr(), b.len() as i32) }.max(0) as usize;
    String::from_utf16_lossy(&b[..len])
}

fn widget(h: HWND, class: &str, s: &str, style: u32, rect: [i32; 4], id: usize) -> HWND {
    let [x, y, w, height] = rect;
    unsafe {
        let c = CreateWindowExW(
            if class == "EDIT" { WS_EX_CLIENTEDGE } else { 0 },
            wide(class).as_ptr(),
            wide(s).as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            x,
            y,
            w,
            height,
            h,
            id as HMENU,
            GetModuleHandleW(null()),
            null(),
        );
        if !c.is_null() {
            SendMessageW(c, WM_SETFONT, GetStockObject(DEFAULT_GUI_FONT) as usize, 1);
            if class == "EDIT" {
                SendMessageW(c, 0xC5, 1024, 0);
            }
        }
        c
    }
}
fn row(h: HWND, label: &str, y: i32, secret: bool) -> HWND {
    widget(h, "STATIC", label, 0, [24, y + 4, 128, 24], 0);
    widget(
        h,
        "EDIT",
        "",
        WS_TABSTOP | ES_AUTOHSCROLL as u32 | if secret { ES_PASSWORD as u32 } else { 0 },
        [154, y, 315, 24],
        0,
    )
}
impl Ui {
    fn build(h: HWND) -> Self {
        widget(
            h,
            "STATIC",
            "FIRETUNNEL   /   OPENFLUX DIRECT",
            0,
            [24, 20, 440, 23],
            0,
        );
        widget(
            h,
            "STATIC",
            "Туннель и окно работают в одном процессе Rust.",
            0,
            [24, 50, 445, 23],
            0,
        );
        let ui = Self {
            exit: row(h, "Сервер : порт", 92, false),
            key: row(h, "Общий ключ", 128, true),
            context: row(h, "Контекст (если задан)", 164, false),
            start: widget(
                h,
                "BUTTON",
                "Подключить",
                WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
                [154, 209, 155, 32],
                START,
            ),
            stop: widget(
                h,
                "BUTTON",
                "Отключить",
                WS_TABSTOP,
                [320, 209, 149, 32],
                STOP,
            ),
            status: widget(
                h,
                "STATIC",
                "Отключён. Для приложений: SOCKS5 127.0.0.1:1081.",
                0,
                [24, 264, 445, 48],
                0,
            ),
            worker: None,
        };
        widget(
            h,
            "STATIC",
            "TCP/IPv4 · без системного VPN",
            0,
            [24, 321, 445, 24],
            0,
        );
        ui.controls(false, false);
        ui
    }
    fn controls(&self, active: bool, stopping: bool) {
        unsafe {
            for c in [self.exit, self.key, self.context, self.start] {
                EnableWindow(c, (!active).into());
            }
            EnableWindow(self.stop, (active && !stopping).into());
        }
    }
    fn connect(&mut self, h: HWND) {
        if self.worker.is_some() {
            return;
        }
        let exit = read(self.exit).trim().to_owned();
        let secret = Zeroizing::new(read(self.key));
        let context = read(self.context).trim().to_owned();
        if exit.is_empty()
            || !exit.contains(':')
            || secret.len() != 64
            || !secret.bytes().all(|b| b.is_ascii_hexdigit())
        {
            say(
                self.status,
                "Укажи адрес с портом и общий ключ из 64 hex-символов.",
            );
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let bound = cancel.clone();
        let (sender, inbox) = mpsc::channel();
        if unsafe { SetTimer(h, TIMER, 120, None) } == 0 {
            say(self.status, "Не запустилась проверка состояния.");
            return;
        }
        let spawn = std::thread::Builder::new()
            .name("openflux-native".into())
            .spawn(move || {
                let established = Tunnel::connect(
                    &exit,
                    DEFAULT_PROXY_PORT,
                    secret.as_bytes(),
                    if context.is_empty() {
                        DEFAULT_CONTEXT
                    } else {
                        &context
                    },
                );
                drop(secret);
                let result = established.and_then(|t| {
                    if bound.load(Relaxed) {
                        return Ok(());
                    }
                    let _ = sender.send(Event::Ready);
                    t.run(&bound)
                });
                let _ = sender.send(Event::Ended(result.map_err(|e| e.kind())));
            });
        if spawn.is_err() {
            unsafe {
                KillTimer(h, TIMER);
            }
            say(self.status, "Не удалось запустить туннель.");
            return;
        }
        self.worker = Some(Worker { cancel, inbox });
        say(self.key, "");
        self.controls(true, false);
        say(self.status, "Подключение и проверка ключа…");
    }
    fn stop(&self) {
        if let Some(w) = &self.worker {
            w.cancel.store(true, Relaxed);
            self.controls(true, true);
            say(self.status, "Отключение…");
        }
    }
    fn poll(&mut self, h: HWND) {
        if let Some(w) = &self.worker {
            let stopped = w.cancel.load(Relaxed);
            match w.inbox.try_recv() {
                Ok(Event::Ready) if !stopped => {
                    say(self.status, "Ключ подтверждён. SOCKS5: 127.0.0.1:1081.")
                }
                Ok(Event::Ended(result)) => {
                    unsafe {
                        KillTimer(h, TIMER);
                    }
                    self.worker = None;
                    self.controls(false, false);
                    say(
                        self.status,
                        if stopped {
                            "Прокси отключён."
                        } else {
                            match result {
                                Err(std::io::ErrorKind::AddrInUse) => {
                                    "Порт 1081 занят. Отключи другой прокси."
                                }
                                Err(std::io::ErrorKind::TimedOut) => {
                                    "Сервер не ответил или ключ не подтвердился."
                                }
                                Err(_) => "Нет соединения. Проверь сервер, ключ и контекст.",
                                Ok(()) => "Прокси отключён.",
                            }
                        },
                    );
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    unsafe {
                        KillTimer(h, TIMER);
                    }
                    self.worker = None;
                    self.controls(false, false);
                    say(self.status, "Туннель остановился.");
                }
                _ => {}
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
            match (w & 0xffff, (w >> 16) & 0xffff) {
                (START, 0) => UI.with_borrow_mut(|u| {
                    if let Some(ui) = u.as_mut() {
                        ui.connect(h)
                    }
                }),
                (STOP, 0) => UI.with_borrow(|u| {
                    if let Some(ui) = u.as_ref() {
                        ui.stop()
                    }
                }),
                _ => {}
            }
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
            unsafe { PostQuitMessage(0) };
            0
        }
        _ => unsafe { DefWindowProcW(h, msg, w, l) },
    }
}

pub fn run() {
    unsafe {
        let name = wide("FireTunnelRustNative");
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
            right: 493,
            bottom: 360,
        };
        AdjustWindowRect(&mut size, styles, 0);
        let h = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            name.as_ptr(),
            wide("FireTunnel Rust — OpenFlux Direct").as_ptr(),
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
            let success = UI.with_borrow(|u| {
                u.as_ref().is_some_and(|ui| {
                    [ui.exit, ui.key, ui.context, ui.start, ui.stop, ui.status]
                        .iter()
                        .all(|p| !p.is_null())
                })
            });
            DestroyWindow(h);
            std::process::exit(if success { 0 } else { 4 });
        }
        ShowWindow(h, SW_SHOW);
        if let Some(exit) = UI.with_borrow(|u| u.as_ref().map(|u| u.exit)) {
            SetFocus(exit);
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
