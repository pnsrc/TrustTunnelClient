//! Small ABI used by the native desktop frontends. No panic crosses the boundary.
use crate::{DEFAULT_CONTEXT, Tunnel};
use std::ffi::{CStr, c_char};
use std::io;
use std::panic::catch_unwind;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering::Relaxed},
};
use zeroize::Zeroizing;

const IDLE: i32 = 0;
const STARTING: i32 = 1;
const READY: i32 = 2;
const STOPPING: i32 = 3;
const INVALID: i32 = -1;
const BUSY: i32 = -2;
const TIMEOUT: i32 = -3;
const FAILED: i32 = -4;
const ALREADY_RUNNING: i32 = -5;

struct Desktop {
    state: i32,
    worker: Option<Arc<AtomicBool>>,
}
static DESKTOP: Mutex<Desktop> = Mutex::new(Desktop {
    state: IDLE,
    worker: None,
});

fn update(action: impl FnOnce(&mut Desktop)) {
    if let Ok(mut desktop) = DESKTOP.lock() {
        action(&mut desktop);
    }
}

fn worker(
    address: &str,
    secret: Zeroizing<Vec<u8>>,
    ctx: &str,
    port: u16,
    stop: &AtomicBool,
) -> io::Result<()> {
    let tunnel = Tunnel::connect_cancellable(address, port, &secret, ctx, stop)?;
    drop(secret);
    update(|desk| {
        if !stop.load(Relaxed) {
            desk.state = READY;
        }
    });
    tunnel.run(stop)
}

unsafe fn start(
    address: *const c_char,
    key: *const c_char,
    context: *const c_char,
    port: u16,
) -> i32 {
    if address.is_null() || key.is_null() || context.is_null() || port == 0 {
        return INVALID;
    }
    // SAFETY: the calling UI promises readable, NUL-terminated strings for this call.
    let (a, k, ctx) = unsafe {
        (
            CStr::from_ptr(address),
            CStr::from_ptr(key),
            CStr::from_ptr(context),
        )
    };
    let (Ok(address), Ok(context)) = (a.to_str(), ctx.to_str()) else {
        return INVALID;
    };
    let address = address.trim();
    let secret = k.to_bytes();
    if address.is_empty()
        || address.len() > 300
        || !valid_endpoint(address)
        || context.len() > 4096
        || secret.len() != 64
        || !secret.iter().all(u8::is_ascii_hexdigit)
    {
        return INVALID;
    }
    let Ok(mut desktop) = DESKTOP.lock() else {
        return FAILED;
    };
    if desktop.worker.is_some() {
        return ALREADY_RUNNING;
    }
    let stop = Arc::new(AtomicBool::new(false));
    desktop.worker = Some(stop.clone());
    desktop.state = STARTING;
    let address = address.to_owned();
    let context = if context.is_empty() {
        DEFAULT_CONTEXT
    } else {
        context
    }
    .to_owned();
    let secret = Zeroizing::new(secret.to_vec());
    let thread = std::thread::Builder::new()
        .name("firetunnel-openflux".into())
        .spawn(move || {
            let result = catch_unwind(|| worker(&address, secret, &context, port, &stop));
            update(|desk| {
                desk.state = if stop.load(Relaxed) {
                    IDLE
                } else {
                    match result {
                        Ok(Ok(())) => IDLE,
                        Ok(Err(e)) if e.kind() == io::ErrorKind::AddrInUse => BUSY,
                        Ok(Err(e)) if e.kind() == io::ErrorKind::TimedOut => TIMEOUT,
                        _ => FAILED,
                    }
                };
                desk.worker = None;
            });
        });
    if thread.is_err() {
        desktop.worker = None;
        desktop.state = FAILED;
        return FAILED;
    }
    0
}

fn valid_endpoint(s: &str) -> bool {
    if s.parse::<std::net::SocketAddr>()
        .is_ok_and(|a| a.port() != 0)
    {
        return true;
    }
    s.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label.as_bytes()[0].is_ascii_alphanumeric()
                    && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            && matches!(port.parse::<u16>(), Ok(1..=65535))
    })
}

/// # Safety
/// All non-null pointers must be readable, NUL-terminated C strings for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ft_start(
    address: *const c_char,
    key: *const c_char,
    context: *const c_char,
    port: u16,
) -> i32 {
    catch_unwind(|| unsafe { start(address, key, context, port) }).unwrap_or(FAILED)
}

#[unsafe(no_mangle)]
pub extern "C" fn ft_stop() {
    update(|desk| {
        if let Some(worker) = &desk.worker {
            worker.store(true, Relaxed);
            desk.state = STOPPING;
        } else {
            desk.state = IDLE;
        }
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn ft_status() -> i32 {
    DESKTOP.lock().map_or(FAILED, |desk| desk.state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::CString,
        net::TcpListener,
        time::{Duration, Instant},
    };
    #[test]
    fn validates_endpoint() {
        for s in ["example.org:443", "127.0.0.1:20", "[::1]:90"] {
            assert!(valid_endpoint(s));
        }
        for s in ["bad:0", "a b:443", "a..b:8", "http://test:8"] {
            assert!(!valid_endpoint(s));
        }
    }
    #[test]
    fn ffi_rejects_bad_key_and_reports_occupied_port() {
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = occupied.local_addr().unwrap().port();
        let address = CString::new("127.0.0.1:1").unwrap();
        let key = CString::new("A".repeat(64)).unwrap();
        let ctx = c"";
        unsafe {
            assert_eq!(
                ft_start(address.as_ptr(), ctx.as_ptr(), ctx.as_ptr(), port),
                INVALID
            );
            assert_eq!(
                ft_start(address.as_ptr(), key.as_ptr(), ctx.as_ptr(), port),
                0
            );
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while ft_status() == STARTING && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(ft_status(), BUSY);
        ft_stop();
        assert_eq!(ft_status(), IDLE);
    }
}
