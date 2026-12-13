//! Small ABI used by the native desktop frontends. No panic crosses the boundary.
use crate::{
    DEFAULT_CONTEXT, Tunnel,
    trusttunnel::{self, Failure, TrustConfig, valid_endpoint},
};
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
const REJECTED: i32 = -6;
const TLS: i32 = -7;

struct Desktop {
    state: i32,
    worker: Option<Arc<AtomicBool>>,
    owner: Option<String>,
}
static DESKTOP: Mutex<Desktop> = Mutex::new(Desktop {
    state: IDLE,
    worker: None,
    owner: None,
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
    let address = address.to_owned();
    let context = if context.is_empty() {
        DEFAULT_CONTEXT
    } else {
        context
    }
    .to_owned();
    let secret = Zeroizing::new(secret.to_vec());
    begin(None, move |stop| {
        worker(&address, secret, &context, port, stop).map_err(map_io)
    })
}

fn map_io(e: io::Error) -> i32 {
    match e.kind() {
        io::ErrorKind::AddrInUse => BUSY,
        io::ErrorKind::TimedOut => TIMEOUT,
        _ => FAILED,
    }
}

fn begin(
    owner: Option<String>,
    action: impl FnOnce(&AtomicBool) -> Result<(), i32> + Send + 'static,
) -> i32 {
    let Ok(mut desktop) = DESKTOP.lock() else {
        return FAILED;
    };
    if desktop.worker.is_some() {
        return ALREADY_RUNNING;
    }
    let stop = Arc::new(AtomicBool::new(false));
    desktop.worker = Some(stop.clone());
    desktop.owner = owner;
    desktop.state = STARTING;
    let thread = std::thread::Builder::new()
        .name("firetunnel-native".into())
        .spawn(move || {
            let result = catch_unwind(std::panic::AssertUnwindSafe(|| action(&stop)));
            update(|desk| {
                desk.state = if stop.load(Relaxed) {
                    IDLE
                } else {
                    match result {
                        Ok(Ok(())) => IDLE,
                        Ok(Err(code)) => code,
                        _ => FAILED,
                    }
                };
                desk.worker = None;
                desk.owner = None;
            });
        });
    if thread.is_err() {
        desktop.worker = None;
        desktop.owner = None;
        desktop.state = FAILED;
        return FAILED;
    }
    0
}

unsafe fn start_trust(ptrs: [*const c_char; 6], port: u16) -> i32 {
    if ptrs.iter().any(|p| p.is_null()) || port == 0 {
        return INVALID;
    }
    let strings = ptrs.map(|ptr| unsafe { CStr::from_ptr(ptr) }.to_str());
    let [
        Ok(endpoint),
        Ok(hostname),
        Ok(sni),
        Ok(username),
        Ok(password),
        Ok(pem),
    ] = strings
    else {
        return INVALID;
    };
    let (endpoint, hostname, sni) = (endpoint.trim(), hostname.trim(), sni.trim());
    if !valid_endpoint(endpoint)
        || hostname.is_empty()
        || hostname.len() > 253
        || sni.len() > 253
        || username.is_empty()
        || password.is_empty()
        || username.len() > 1024
        || password.len() > 1024
        || username.contains(':')
        || username
            .chars()
            .chain(password.chars())
            .any(char::is_control)
        || pem.len() > 65536
        || pem.contains("PRIVATE KEY")
    {
        return INVALID;
    }
    let conf = TrustConfig {
        endpoint: endpoint.into(),
        hostname: hostname.into(),
        sni: sni.into(),
        username: username.into(),
        password: Zeroizing::new(password.into()),
        pem: pem.into(),
    };
    start_trust_config(conf, None, port)
}

pub(crate) fn start_managed(conf: TrustConfig, id: String, port: u16) -> i32 {
    start_trust_config(conf, Some(id), port)
}

pub(crate) fn stop_enrolled(id: &str) {
    update(|desk| {
        if desk.owner.as_deref() == Some(id) {
            if let Some(worker) = &desk.worker {
                worker.store(true, Relaxed);
                desk.state = STOPPING;
            }
        }
    });
}

fn start_trust_config(conf: TrustConfig, owner: Option<String>, port: u16) -> i32 {
    begin(owner, move |stop| {
        trusttunnel::serve(conf, port, stop, || {
            update(|desk| {
                if !stop.load(Relaxed) {
                    desk.state = READY;
                }
            });
        })
        .map_err(|e| match e {
            Failure::Io(e) => map_io(e),
            Failure::Auth => REJECTED,
            Failure::Cert => TLS,
            Failure::Timeout => TIMEOUT,
            Failure::Configuration => INVALID,
            _ => FAILED,
        })
    })
}

/// # Safety
/// All non-null pointers must be readable, NUL-terminated UTF-8 strings for this call.
/// `sni` and `pem` should be empty strings when unspecified.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ft_start_trusttunnel(
    address: *const c_char,
    hostname: *const c_char,
    sni: *const c_char,
    username: *const c_char,
    password: *const c_char,
    pem: *const c_char,
    port: u16,
) -> i32 {
    catch_unwind(|| unsafe { start_trust([address, hostname, sni, username, password, pem], port) })
        .unwrap_or(FAILED)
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
    static DESKTOP_TEST: Mutex<()> = Mutex::new(());

    #[test]
    fn only_a_matching_revoked_profile_stops_the_session() {
        let _test = DESKTOP_TEST.lock().unwrap();
        let id = String::from("enroll_0123456789abcdef");
        assert_eq!(
            begin(Some(id.clone()), |stop| {
                let end = Instant::now() + Duration::from_secs(3);
                while !stop.load(Relaxed) && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(())
            }),
            0
        );
        stop_enrolled("enroll_ffffffffffffffff");
        assert_eq!(ft_status(), STARTING);
        stop_enrolled(&id);
        let until = Instant::now() + Duration::from_secs(1);
        while ft_status() == STOPPING && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(ft_status(), IDLE);
    }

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
        let _test = DESKTOP_TEST.lock().unwrap();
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
