//! FireTunnel dashboard enrollment, matching the Android wire contract.
use crate::desktop_ffi;
use crate::trusttunnel::{self, TrustConfig};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
#[cfg(any(windows, target_os = "macos"))]
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{Url, blocking::Client, redirect::Policy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::{CStr, c_char};
use std::fs;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{
    Mutex, OnceLock,
    mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

const MAX_PROFILES: usize = 16;
const MAX_TOML: u64 = 128 * 1024;
const MAX_VAULT: u64 = 6 * 1024 * 1024;
const REFRESH: Duration = Duration::from_secs(30 * 60);
const THROTTLE: Duration = Duration::from_secs(60);
const MAGIC: &[u8] = b"FireTunnel enrollment vault v1";
const INITIAL: &str = r#"{"busy":false,"note":"Подписки не запущены.","profiles":[]}"#;

#[derive(Clone, Serialize, Deserialize)]
struct Record {
    url: String,
    toml: String,
    updated: u64,
}
impl Drop for Record {
    fn drop(&mut self) {
        self.url.zeroize();
        self.toml.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
struct Store {
    fingerprint: String,
    profiles: BTreeMap<String, Record>,
}
struct Vault {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").expect("write string");
    }
    s
}
fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut value = [0; N];
    getrandom::fill(&mut value).map_err(io::Error::other)?;
    Ok(value)
}
fn fingerprint(identity: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(identity.as_bytes());
    digest.update(b":firetunnel");
    hex(&digest.finalize())
}
fn profile_id(url: &Url) -> String {
    format!(
        "enroll_{}",
        &hex(&Sha256::digest(url.as_str().as_bytes()))[..16]
    )
}
fn valid_id(id: &str) -> bool {
    id.strip_prefix("enroll_")
        .is_some_and(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}
fn parse_link(raw: &str) -> Option<Url> {
    if raw.len() > 6144 || raw.trim().chars().any(char::is_control) {
        return None;
    }
    let link = Url::parse(raw.trim()).ok()?;
    let target = match link.scheme() {
        "https" => link,
        "firetunnel"
            if link.host_str()?.eq_ignore_ascii_case("enroll")
                && link.username().is_empty()
                && link.password().is_none()
                && link.port().is_none()
                && link.fragment().is_none()
                && matches!(link.path(), "" | "/") =>
        {
            let mut params = link.query_pairs().filter(|(k, _)| k == "url");
            let (_, value) = params.next()?;
            if params.next().is_some() || value.chars().any(char::is_control) {
                return None;
            }
            Url::parse(value.trim()).ok()?
        }
        _ => return None,
    };
    (target.scheme() == "https"
        && target.has_host()
        && target.path() != "/"
        && target.fragment().is_none()
        && target.username().is_empty()
        && target.password().is_none())
    .then_some(target)
}

impl Vault {
    fn with_key(path: PathBuf, key: [u8; 32]) -> Self {
        Self {
            path,
            key: Zeroizing::new(key),
        }
    }
    fn open(dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let path = dir.join("enrollment-v1.bin");
        let key = vault_key(path.try_exists()?)?;
        Ok(Self::with_key(path, key))
    }
    fn load(&self) -> io::Result<Store> {
        if !self.path.try_exists()? {
            let random_id = Zeroizing::new(hex(&random::<32>()?));
            return Ok(Store {
                fingerprint: fingerprint(&random_id),
                profiles: BTreeMap::new(),
            });
        }
        let mut data = Vec::new();
        fs::File::open(&self.path)?
            .take(MAX_VAULT + 1)
            .read_to_end(&mut data)?;
        if data.len() < 12 + 16 || data.len() as u64 > MAX_VAULT {
            return Err(io::Error::other("Invalid enrollment vault"));
        }
        let clear = Aes256Gcm::new_from_slice(self.key.as_ref())
            .expect("32-byte vault key")
            .decrypt(
                Nonce::from_slice(&data[..12]),
                Payload {
                    msg: &data[12..],
                    aad: MAGIC,
                },
            )
            .map_err(|_| io::Error::other("Cannot authenticate enrollment vault"))?;
        let clear = Zeroizing::new(clear);
        serde_json::from_slice(&clear).map_err(|_| io::Error::other("Invalid enrollment vault"))
    }
    fn save(&self, store: &Store) -> io::Result<()> {
        let clear = Zeroizing::new(
            serde_json::to_vec(store).map_err(|_| io::Error::other("Cannot serialize vault"))?,
        );
        if clear.len() as u64 > MAX_VAULT - 32 {
            return Err(io::Error::other("Vault too large"));
        }
        let nonce = random::<12>()?;
        let payload = Aes256Gcm::new_from_slice(self.key.as_ref())
            .expect("32-byte vault key")
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &clear,
                    aad: MAGIC,
                },
            )
            .map_err(|_| io::Error::other("Cannot encrypt enrollment vault"))?;
        let mut out = tempfile::NamedTempFile::new_in(
            self.path
                .parent()
                .ok_or_else(|| io::Error::other("Missing vault folder"))?,
        )?;
        out.write_all(&nonce)?;
        out.write_all(&payload)?;
        out.as_file().sync_all()?;
        out.persist(&self.path).map_err(|e| e.error)?;
        // Persist the replacement directory entry on systems with fsync directories.
        #[cfg(unix)]
        if let Some(parent) = self.path.parent() {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn vault_key(existing: bool) -> io::Result<[u8; 32]> {
    fn fail() -> io::Error {
        io::Error::other("Native credential store unavailable")
    }
    let entry =
        keyring::Entry::new("io.firetunnel.native.enrollment", "vault-v1").map_err(|_| fail())?;
    match entry.get_password() {
        Ok(s) => {
            let s = Zeroizing::new(s);
            let decoded = Zeroizing::new(STANDARD.decode(s.as_bytes()).map_err(|_| fail())?);
            <[u8; 32]>::try_from(decoded.as_slice()).map_err(|_| fail())
        }
        Err(keyring::Error::NoEntry) if !existing => {
            let key = Zeroizing::new(random::<32>()?);
            let value = Zeroizing::new(STANDARD.encode(key.as_ref()));
            entry.set_password(&value).map_err(|_| fail())?;
            Ok(*key)
        }
        _ => Err(fail()),
    }
}
#[cfg(not(any(windows, target_os = "macos")))]
fn vault_key(_: bool) -> io::Result<[u8; 32]> {
    Err(io::Error::other("Native credential store unavailable"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResultType {
    Updated,
    Revoked,
    NoAccess,
    UnknownLink,
    RateLimited,
    Temporary,
    InvalidConfig,
    Unsupported,
    Refused,
    Skipped,
    Storage,
}
impl ResultType {
    fn message(self) -> &'static str {
        match self {
            Self::Updated => "Профиль обновлён.",
            Self::Revoked => "Кабинет отозвал доступ устройства.",
            Self::NoAccess => "У устройства больше нет доступа по этой подписке.",
            Self::UnknownLink => "Ссылка больше не действует.",
            Self::RateLimited => "Слишком много запросов. Повтори позже.",
            Self::Temporary => "Кабинет недоступен. Сохранённые профили не изменены.",
            Self::InvalidConfig => "Кабинет вернул некорректный конфиг TrustTunnel.",
            Self::Unsupported => {
                "Конфиг требует параметры TrustTunnel, которые пока не поддерживаются."
            }
            Self::Refused => "Кабинет не принял запрос.",
            Self::Skipped => "Профиль уже проверен недавно.",
            Self::Storage => "Не удалось сохранить изменение в зашифрованном хранилище.",
        }
    }
}
fn fetch(
    client: &Client,
    url: Url,
    fingerprint: &str,
    name: &str,
) -> Result<Zeroizing<String>, ResultType> {
    let reply = client
        .post(url)
        .header("Accept", "application/toml, application/json")
        .json(&serde_json::json!({"fingerprint":fingerprint,"name":name}))
        .send()
        .map_err(|_| ResultType::Temporary)?;
    let code = reply.status().as_u16();
    match code {
        200 | 403 | 404 => {
            let mut body = Zeroizing::new(String::new());
            reply
                .take(MAX_TOML + 1)
                .read_to_string(&mut body)
                .map_err(|_| {
                    if code == 200 {
                        ResultType::InvalidConfig
                    } else {
                        ResultType::Revoked
                    }
                })?;
            if code != 200 {
                let error = serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v.get("error").and_then(|v| v.as_str()).map(str::to_owned));
                return Err(match error.as_deref() {
                    Some("device_revoked") => ResultType::Revoked,
                    Some("no_access") => ResultType::NoAccess,
                    Some("unknown_link") => ResultType::UnknownLink,
                    _ if code == 404 => ResultType::UnknownLink,
                    _ => ResultType::Revoked,
                });
            }
            if body.is_empty() || body.len() as u64 > MAX_TOML {
                return Err(ResultType::InvalidConfig);
            }
            Ok(body)
        }
        429 => Err(ResultType::RateLimited),
        500..=599 => Err(ResultType::Temporary),
        _ => Err(ResultType::Refused),
    }
}
fn endpoint_addr(value: &str) -> Option<String> {
    let v = value.trim();
    if trusttunnel::valid_endpoint(v) {
        return Some(v.to_owned());
    }
    if let Ok(ip) = v.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Some(std::net::SocketAddr::new(ip, 443).to_string());
    }
    trusttunnel::valid_domain(v).then(|| format!("{v}:443"))
}
fn profile(t: &str) -> Result<TrustConfig, ResultType> {
    let parsed = t
        .parse::<toml::Table>()
        .map_err(|_| ResultType::InvalidConfig)?;
    let ep = parsed
        .get("endpoint")
        .and_then(toml::Value::as_table)
        .ok_or(ResultType::InvalidConfig)?;
    let str_field = |key| {
        ep.get(key)
            .and_then(toml::Value::as_str)
            .unwrap_or_default()
    };
    let transport = str_field("upstream_protocol").to_ascii_lowercase();
    if !matches!(transport.as_str(), "" | "http2" | "auto")
        || !str_field("client_random").is_empty()
        || !str_field("client_random_auth_key").is_empty()
    {
        return Err(ResultType::Unsupported);
    }
    let raw_name = str_field("hostname").trim();
    let mut sni = str_field("custom_sni").trim();
    let hostname = if let Some((sent, verified)) = raw_name.split_once('|') {
        if !sni.is_empty() {
            return Err(ResultType::InvalidConfig);
        }
        sni = sent;
        if verified.is_empty() { sent } else { verified }
    } else {
        raw_name
    };
    let address = ep
        .get("addresses")
        .and_then(toml::Value::as_array)
        .and_then(|list| {
            list.iter()
                .filter_map(toml::Value::as_str)
                .find_map(endpoint_addr)
        })
        .ok_or(ResultType::InvalidConfig)?;
    let username = str_field("username");
    let password = str_field("password");
    let pem = str_field("certificate");
    if hostname.is_empty()
        || hostname.len() > 253
        || sni.len() > 253
        || !(trusttunnel::valid_domain(hostname) || hostname.parse::<IpAddr>().is_ok())
        || (!sni.is_empty() && !trusttunnel::valid_domain(sni))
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
        return Err(ResultType::InvalidConfig);
    }
    // Never honor a remote request to disable certificate verification.
    Ok(TrustConfig {
        endpoint: address,
        hostname: hostname.into(),
        sni: sni.into(),
        username: username.into(),
        password: Zeroizing::new(password.into()),
        pem: pem.into(),
    })
}

#[derive(Serialize)]
struct ProfileView {
    id: String,
    name: String,
    host: String,
    updated: u64,
}
#[derive(Serialize)]
struct View {
    busy: bool,
    note: String,
    profiles: Vec<ProfileView>,
}
static SNAPSHOT: Mutex<Option<String>> = Mutex::new(None);
fn view(store: Option<&Store>, busy: bool, note: &str) {
    let profiles = store
        .map(|s| {
            s.profiles
                .iter()
                .filter_map(|(id, r)| {
                    let url = parse_link(&r.url)?;
                    let config = profile(&r.toml).ok()?;
                    Some(ProfileView {
                        id: id.clone(),
                        name: config.hostname,
                        host: url.host_str()?.into(),
                        updated: r.updated,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    if let (Ok(mut out), Ok(value)) = (
        SNAPSHOT.lock(),
        serde_json::to_string(&View {
            busy,
            note: note.into(),
            profiles,
        }),
    ) {
        *out = Some(value);
    }
}
struct Manager {
    vault: Vault,
    state: Store,
    client: Client,
    name: String,
    attempts: BTreeMap<String, Instant>,
}
impl Manager {
    fn make(dir: &Path, name: String) -> io::Result<Self> {
        let vault = Vault::open(dir)?;
        let state = vault.load()?;
        // Persist the per-installation fingerprint before any device registration.
        vault.save(&state)?;
        let client = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .referer(false)
            .no_proxy()
            .connect_timeout(Duration::from_secs(7))
            .timeout(Duration::from_secs(14))
            .build()
            .map_err(|_| io::Error::other("Cannot initialize HTTPS"))?;
        Ok(Self {
            vault,
            state,
            client,
            name,
            attempts: BTreeMap::new(),
        })
    }
    fn commit(&self) -> Result<(), ResultType> {
        self.vault
            .save(&self.state)
            .map_err(|_| ResultType::Storage)
    }
    fn remove(&mut self, id: &str) -> Result<(), ResultType> {
        self.state.profiles.remove(id);
        self.attempts.remove(id);
        desktop_ffi::stop_enrolled(id);
        self.commit()
    }
    fn sync(&mut self, id: &str, url: Url) -> ResultType {
        if self
            .attempts
            .get(id)
            .is_some_and(|t| t.elapsed() < THROTTLE)
        {
            return ResultType::Skipped;
        }
        if self.attempts.len() >= MAX_PROFILES * 4 && !self.attempts.contains_key(id) {
            self.attempts.retain(|_, t| t.elapsed() < THROTTLE);
            if self.attempts.len() >= MAX_PROFILES * 4 {
                return ResultType::RateLimited;
            }
        }
        if !self.state.profiles.contains_key(id) && self.state.profiles.len() >= MAX_PROFILES {
            return ResultType::Refused;
        }
        self.attempts.insert(id.to_owned(), Instant::now());
        match fetch(
            &self.client,
            url.clone(),
            &self.state.fingerprint,
            &self.name,
        ) {
            Ok(body) => {
                if let Err(e) = profile(&body) {
                    return e;
                }
                let old = self.state.profiles.insert(
                    id.to_owned(),
                    Record {
                        url: url.as_str().into(),
                        toml: body.to_string(),
                        updated: SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs(),
                    },
                );
                if let Err(error) = self.commit() {
                    self.state.profiles.remove(id);
                    if let Some(old) = old {
                        self.state.profiles.insert(id.into(), old);
                    }
                    return error;
                }
                ResultType::Updated
            }
            Err(kind @ (ResultType::Revoked | ResultType::NoAccess | ResultType::UnknownLink)) => {
                self.remove(id).err().unwrap_or(kind)
            }
            Err(e) => e,
        }
    }
    fn sync_saved(&mut self, id: &str) -> ResultType {
        let url = self.state.profiles.get(id).and_then(|r| parse_link(&r.url));
        match url {
            Some(url) => self.sync(id, url),
            None => ResultType::Refused,
        }
    }
    fn all(&mut self, receiver: &Receiver<Command>) -> Option<Command> {
        let mut update = None;
        for id in self.state.profiles.keys().cloned().collect::<Vec<_>>() {
            let outcome = self.sync_saved(&id);
            if !matches!(outcome, ResultType::Skipped | ResultType::Updated) || update.is_none() {
                update = Some(outcome);
            }
            if let Ok(pending) = receiver.try_recv() {
                view(
                    Some(&self.state),
                    false,
                    update.unwrap_or(ResultType::Skipped).message(),
                );
                return Some(pending);
            }
        }
        view(
            Some(&self.state),
            false,
            update.map_or("Нет профилей из кабинета.", ResultType::message),
        );
        None
    }
    fn work(&mut self, cmd: Command) -> &'static str {
        match cmd {
            Command::Add(url) => self.sync(&profile_id(&url), url).message(),
            Command::Refresh(id) => self.sync_saved(&id).message(),
            Command::Remove(id) => self
                .remove(&id)
                .err()
                .map_or("Профиль удалён с этого устройства.", ResultType::message),
            Command::Connect(id, port) => {
                let status = self.sync_saved(&id);
                if matches!(
                    status,
                    ResultType::Revoked
                        | ResultType::NoAccess
                        | ResultType::UnknownLink
                        | ResultType::Unsupported
                        | ResultType::Storage
                ) {
                    return status.message();
                }
                let Some(r) = self.state.profiles.get(&id) else {
                    return "Подписка не найдена или больше не действует.";
                };
                match profile(&r.toml) {
                    Ok(config) => {
                        if desktop_ffi::start_managed(config, id, port) == 0 {
                            "Подключаю профиль из кабинета."
                        } else {
                            "Сначала отключи текущее подключение."
                        }
                    }
                    Err(e) => e.message(),
                }
            }
        }
    }
}

enum Command {
    Add(Url),
    Refresh(String),
    Remove(String),
    Connect(String, u16),
}
static SENDER: OnceLock<SyncSender<Command>> = OnceLock::new();
static START_LOCK: Mutex<()> = Mutex::new(());
fn service(dir: PathBuf, name: String, receiver: Receiver<Command>) {
    let mut m = match Manager::make(&dir, name) {
        Ok(m) => m,
        Err(_) => {
            view(
                None,
                false,
                "Не удалось открыть зашифрованное хранилище подписок.",
            );
            return;
        }
    };
    let mut pending = m.all(&receiver);
    let mut next = Instant::now() + REFRESH;
    loop {
        let cmd = if let Some(cmd) = pending.take() {
            Ok(cmd)
        } else {
            receiver.recv_timeout(next.saturating_duration_since(Instant::now()))
        };
        match cmd {
            Ok(cmd) => {
                view(Some(&m.state), true, "Проверяю подписку…");
                let note = m.work(cmd);
                view(Some(&m.state), false, note);
            }
            Err(RecvTimeoutError::Timeout) => {
                pending = m.all(&receiver);
                next = Instant::now() + REFRESH;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}
fn safe(action: impl FnOnce() -> i32) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(action)).unwrap_or(-4)
}
unsafe fn text(ptr: *const c_char, max: usize) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: the foreign caller must supply a readable NUL-terminated string.
    let s = unsafe { CStr::from_ptr(ptr) }.to_str().ok()?;
    (s.len() <= max).then(|| s.to_owned())
}
fn enqueue(cmd: Command) -> i32 {
    match SENDER.get().map(|sender| sender.try_send(cmd)) {
        Some(Ok(())) => 0,
        Some(Err(mpsc::TrySendError::Full(_))) => -5,
        _ => -4,
    }
}

/// # Safety
/// Both inputs must be readable NUL-terminated UTF-8 strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ft_enroll_init(
    directory: *const c_char,
    device_name: *const c_char,
) -> i32 {
    safe(|| {
        let (Some(dir), Some(name)) = (unsafe { text(directory, 8192) }, unsafe {
            text(device_name, 128)
        }) else {
            return -1;
        };
        let path = PathBuf::from(dir);
        if !path.is_absolute() || name.trim().is_empty() || name.chars().any(char::is_control) {
            return -1;
        }
        let Ok(_lock) = START_LOCK.lock() else {
            return -4;
        };
        if SENDER.get().is_some() {
            return 0;
        }
        let (sender, receiver) = mpsc::sync_channel(4);
        view(None, true, "Открываю хранилище подписок…");
        if std::thread::Builder::new()
            .name("firetunnel-enrollment".into())
            .spawn(move || service(path, name, receiver))
            .is_err()
        {
            return -4;
        }
        let _ = SENDER.set(sender);
        0
    })
}
/// # Safety
/// A readable NUL-terminated UTF-8 enrollment link.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ft_enroll_add(link: *const c_char) -> i32 {
    safe(|| {
        let Some(link) = (unsafe { text(link, 6144) }) else {
            return -1;
        };
        let link = Zeroizing::new(link);
        parse_link(&link).map_or(-1, |url| enqueue(Command::Add(url)))
    })
}
/// # Safety
/// A readable NUL-terminated UTF-8 profile ID. op: 0 refresh, 1 remove, 2 connect.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ft_enroll_profile(id: *const c_char, op: i32, port: u16) -> i32 {
    safe(|| {
        let Some(id) = (unsafe { text(id, 32) }) else {
            return -1;
        };
        if !valid_id(&id) {
            return -1;
        }
        match op {
            0 => enqueue(Command::Refresh(id)),
            1 => enqueue(Command::Remove(id)),
            2 if port != 0 => enqueue(Command::Connect(id, port)),
            _ => -1,
        }
    })
}
/// # Safety
/// If non-null, output must be writable for at least capacity bytes.
/// Returns the number of bytes needed, including a terminating NUL. No partial data is copied.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ft_enroll_snapshot(output: *mut u8, capacity: usize) -> usize {
    std::panic::catch_unwind(|| {
        let Ok(value) = SNAPSHOT.lock() else {
            return 0;
        };
        let bytes = value.as_deref().unwrap_or(INITIAL).as_bytes();
        let size = bytes.len() + 1;
        if !output.is_null() && capacity >= size {
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
                output.add(bytes.len()).write(0);
            }
        }
        size
    })
    .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::BufRead, net::TcpListener};
    const TOML: &str = r#"
[endpoint]
hostname = "front.example.org|vpn.example.org"
addresses = ["127.0.0.1:443"]
username = "fixture-user"
password = "fixture-password"
upstream_protocol = "http2"
"#;
    #[test]
    fn validates_links_without_sending_or_leaking_tokens() {
        let plain = "https://example.org/enroll/sample";
        let nested = "firetunnel://enroll?url=https%3A%2F%2Fexample.org%2Fenroll%2Fsample";
        assert_eq!(parse_link(nested).unwrap().as_str(), plain);
        for bad in [
            "http://example.org/enroll/sample",
            "https://u:p@example.org/enroll/a",
            "https://example.org/",
            "firetunnel://wrong?url=https://example.org/x",
            "https://example.org/enroll/a#private",
            "firetunnel://enroll?url=https://example.org/a&url=https://example.org/b",
        ] {
            assert!(parse_link(bad).is_none());
        }
        let id = profile_id(&parse_link(plain).unwrap());
        assert!(valid_id(&id));
        assert!(!id.contains("sample"));
        let c = profile(TOML).unwrap();
        assert_eq!(c.hostname, "vpn.example.org");
        assert_eq!(c.sni, "front.example.org");
        assert!(matches!(
            profile(&TOML.replace("http2", "http3")),
            Err(ResultType::Unsupported)
        ));
    }

    #[test]
    fn real_https_post_cache_throttle_and_revocation() {
        let temp = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into();
        let tls = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        let tls = std::sync::Arc::new(tls);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = Url::parse(&format!(
            "https://localhost:{}/enroll/test-secret",
            listener.local_addr().unwrap().port()
        ))
        .unwrap();
        let expected_fp = fingerprint("test-desktop");
        let check_fp = expected_fp.clone();
        let server = std::thread::spawn(move || {
            for (status, body) in [
                (200, TOML),
                (429, ""),
                (403, r#"{"error":"device_revoked","message":"test"}"#),
            ] {
                let (s, _) = listener.accept().unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut stream = rustls::StreamOwned::new(
                    rustls::ServerConnection::new(tls.clone()).unwrap(),
                    s,
                );
                let mut reader = io::BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line.trim(), "POST /enroll/test-secret HTTP/1.1");
                let mut content_length = 0;
                let mut accept = false;
                loop {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    let l = line.to_ascii_lowercase();
                    if let Some(len) = l.strip_prefix("content-length:") {
                        content_length = len.trim().parse::<usize>().unwrap();
                    }
                    if l.starts_with("accept: application/toml, application/json") {
                        accept = true;
                    }
                }
                assert!(accept);
                let mut bytes = vec![0; content_length];
                reader.read_exact(&mut bytes).unwrap();
                let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(payload["fingerprint"], check_fp);
                assert_eq!(payload["name"], "Fixture desktop");
                write!(stream,"HTTP/1.1 {status} Fixture\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len()).unwrap();
                stream.flush().unwrap();
            }
        });
        let path = temp.path().join("vault");
        let vault = Vault::with_key(path.clone(), [77; 32]);
        let state = Store {
            fingerprint: expected_fp,
            profiles: BTreeMap::new(),
        };
        let client = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .referer(false)
            .no_proxy()
            .add_root_certificate(
                reqwest::Certificate::from_pem(cert.cert.pem().as_bytes()).unwrap(),
            )
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let mut manager = Manager {
            vault,
            state,
            client,
            name: "Fixture desktop".into(),
            attempts: BTreeMap::new(),
        };
        let id = profile_id(&endpoint);
        assert_eq!(manager.sync(&id, endpoint), ResultType::Updated);
        assert_eq!(manager.sync_saved(&id), ResultType::Skipped);
        let encrypted = fs::read(&path).unwrap();
        assert!(!encrypted.windows(11).any(|w| w == b"test-secret"));
        assert!(!encrypted.windows(16).any(|w| w == b"fixture-password"));
        assert_eq!(manager.vault.load().unwrap().profiles.len(), 1);
        assert!(Vault::with_key(path, [78; 32]).load().is_err());
        manager.attempts.clear();
        assert_eq!(manager.sync_saved(&id), ResultType::RateLimited);
        assert_eq!(manager.state.profiles.len(), 1);
        manager.attempts.clear();
        assert_eq!(manager.sync_saved(&id), ResultType::Revoked);
        assert!(manager.state.profiles.is_empty());
        assert!(manager.vault.load().unwrap().profiles.is_empty());
        server.join().unwrap();
    }
}
