use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering::Relaxed},
};
use std::time::{Duration, Instant};
use tempfile::TempDir;

pub const PROXY: u16 = 1081;
pub const TLS: &[&str] = &[
    "chrome",
    "chrome_canary",
    "safari",
    "firefox",
    "okhttp",
    "openssl",
    "boringssl",
];
pub const PROTOCOLS: &[&str] = &["http2", "http3"];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Trust,
    Flux,
}

pub struct Profile<'a> {
    pub engine: Engine,
    pub endpoint: &'a str,
    pub hostname: &'a str,
    pub login: &'a str,
    pub password: &'a str,
    pub sni: &'a str,
    pub tls: &'a str,
    pub protocol: &'a str,
    pub key: &'a str,
    pub certificate: &'a str,
}

fn domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn addr(s: &str) -> bool {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return a.port() != 0;
    }
    s.rsplit_once(':')
        .is_some_and(|(host, port)| domain(host) && matches!(port.parse::<u16>(), Ok(1..=65535)))
}

fn literal(s: &str) -> String {
    toml::Value::String(s.into()).to_string()
}

impl Profile<'_> {
    fn config(&self, port: u16) -> Result<String, &'static str> {
        if !addr(self.endpoint) {
            return Err("Укажи адрес сервера и порт: example.org:443.");
        }
        match self.engine {
            Engine::Flux => {
                if self.key.len() != 64 || !self.key.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("Ключ OpenFlux: ровно 64 шестнадцатеричных символа.");
                }
                Ok(format!(
                    "[Interface]\nRole = client\nInbound = socks5\nSocks5 = 127.0.0.1:{port}\nEncryptionKeyFile = key\n\n[Transport \"direct\"]\nPriority = 100\nDial = {}\n",
                    self.endpoint
                ))
            }
            Engine::Trust => {
                if !domain(self.hostname) || (!self.sni.is_empty() && !domain(self.sni)) {
                    return Err("Укажи домен сертификата и, если нужен, отдельный SNI.");
                }
                let client_addr: SocketAddr = self
                    .endpoint
                    .parse()
                    .map_err(|_| "Для TrustTunnel укажи IP сервера и порт, а домен отдельно.")?;
                if !TLS.contains(&self.tls) || !PROTOCOLS.contains(&self.protocol) {
                    return Err("Неизвестный TLS-профиль или протокол.");
                }
                if self.login.is_empty()
                    || self.password.is_empty()
                    || [self.login, self.password]
                        .iter()
                        .any(|s| s.len() > 1024 || s.chars().any(char::is_control))
                {
                    return Err("Нужны логин и пароль без управляющих символов.");
                }
                if !self.certificate.is_empty()
                    && (self.certificate.len() > 65536
                        || !self
                            .certificate
                            .trim_start()
                            .starts_with("-----BEGIN CERTIFICATE-----")
                        || !self
                            .certificate
                            .trim_end()
                            .ends_with("-----END CERTIFICATE-----")
                        || self.certificate.contains("PRIVATE KEY"))
                {
                    return Err("Нужен публичный сертификат PEM, не приватный ключ.");
                }
                Ok(format!(
                    "loglevel = \"info\"\nvpn_mode = \"general\"\nkillswitch_enabled = false\n[endpoint]\nhostname = {}\naddresses = [{}]\nusername = {}\npassword = {}\ncustom_sni = {}\ntls_profile = {}\nupstream_protocol = {}\nskip_verification = false\ncertificate = {}\n[listener.socks]\naddress = \"127.0.0.1:{port}\"\n",
                    literal(self.hostname),
                    literal(&client_addr.to_string()),
                    literal(self.login),
                    literal(self.password),
                    literal(self.sni),
                    literal(self.tls),
                    literal(self.protocol),
                    literal(self.certificate)
                ))
            }
        }
    }
}

fn binary_spec(e: Engine) -> (&'static str, &'static str) {
    match (cfg!(windows), e) {
        (true, Engine::Trust) => (
            "trusttunnel_client.exe",
            "ef91763c9ea5a38bb6aa09f817881af853813bf833f06612755aea428748cce9",
        ),
        (true, Engine::Flux) => (
            "openflux.exe",
            "f498bb3a81cd371c5808e4519a092d1e659f24a5f9bbbe7be4962b2ab3d8328b",
        ),
        (false, Engine::Trust) => (
            "trusttunnel_client",
            "d543f9c826b5a3c445f59092b47bf15124b8113baa341f123eb8cee44d7ae3dc",
        ),
        (false, Engine::Flux) => (
            "openflux",
            "bc908ede7b3384cca600c1146528963943a462b6d344171ca08f2e1f85efbb38",
        ),
    }
}

fn write_private(path: &Path, contents: &[u8], executable: bool) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if executable { 0o700 } else { 0o600 });
    }
    let _ = executable;
    opts.open(path)?.write_all(contents)
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Status {
    Starting,
    FluxReady,
    TrustReady,
    Stopped,
    TimedOut,
}

pub struct Session {
    child: Child,
    _dir: TempDir,
    port: u16,
    engine: Engine,
    authenticated: Arc<AtomicBool>,
    listening: Arc<AtomicBool>,
    start: Instant,
    ready: bool,
    #[cfg(windows)]
    _job: Job,
}

impl Session {
    pub fn start(p: &Profile<'_>, engines: &Path, port: u16) -> Result<Self, String> {
        let config = p.config(port)?;
        TcpListener::bind(("127.0.0.1", port))
            .map_err(|_| format!("Локальный порт {port} занят."))?;
        let (name, expected) = binary_spec(p.engine);
        let source = engines.join(name);
        let bytes = {
            let file =
                std::fs::File::open(source).map_err(|_| format!("Не найден engines/{name}."))?;
            let mut data = Vec::new();
            file.take(48 * 1024 * 1024)
                .read_to_end(&mut data)
                .map_err(|_| "Не удалось прочитать движок.")?;
            data
        };
        if format!("{:x}", Sha256::digest(&bytes)) != expected {
            return Err("Контрольная сумма движка не совпала. Запуск отменён.".into());
        }
        let dir = tempfile::Builder::new()
            .prefix("firetunnel-")
            .tempdir()
            .map_err(|_| "Не удалось подготовить временную папку.")?;
        let exe = dir.path().join(name);
        let config_path = dir.path().join(if p.engine == Engine::Flux {
            "openflux.conf"
        } else {
            "trusttunnel.toml"
        });
        write_private(&exe, &bytes, true).map_err(|_| "Не удалось подготовить движок.")?;
        write_private(&config_path, config.as_bytes(), false)
            .map_err(|_| "Не удалось записать конфигурацию.")?;
        if p.engine == Engine::Flux {
            write_private(&dir.path().join("key"), p.key.as_bytes(), false)
                .map_err(|_| "Не удалось подготовить ключ.")?;
        }
        #[cfg(windows)]
        let job = Job::new().map_err(|_| "Не удалось подготовить безопасную остановку движка.")?;
        let mut cmd = Command::new(exe);
        if p.engine == Engine::Flux {
            cmd.arg("--negotiate");
        }
        cmd.arg("--config")
            .arg(config_path)
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_remove("LD_PRELOAD")
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("DYLD_INSERT_LIBRARIES");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        let mut child = cmd.spawn().map_err(|_| "Не удалось запустить движок.")?;
        #[cfg(windows)]
        if job.attach(&child).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(
                "Windows не позволила привязать движок к окну. Подключение остановлено.".into(),
            );
        }
        let authenticated = Arc::new(AtomicBool::new(false));
        let listening = Arc::new(AtomicBool::new(false));
        let expected_address = format!("SOCKS5 on 127.0.0.1:{port}");
        let mut readers: Vec<Box<dyn Read + Send>> = Vec::new();
        if let Some(pipe) = child.stdout.take() {
            readers.push(Box::new(pipe));
        }
        if let Some(pipe) = child.stderr.take() {
            readers.push(Box::new(pipe));
        }
        for pipe in readers {
            let (a, l, h) = (
                authenticated.clone(),
                listening.clone(),
                expected_address.clone(),
            );
            std::thread::spawn(move || {
                for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                    if line.contains("Authenticated peer:") {
                        a.store(true, Relaxed);
                    }
                    if line.contains("Running as CLIENT (") && line.contains(&h) {
                        l.store(true, Relaxed);
                    }
                }
            });
        }
        Ok(Self {
            child,
            _dir: dir,
            port,
            engine: p.engine,
            authenticated,
            listening,
            start: Instant::now(),
            ready: false,
            #[cfg(windows)]
            _job: job,
        })
    }

    pub fn status(&mut self) -> Status {
        if !matches!(self.child.try_wait(), Ok(None)) {
            return Status::Stopped;
        }
        if !self.ready {
            self.ready = (self.engine == Engine::Trust
                || (self.authenticated.load(Relaxed) && self.listening.load(Relaxed)))
                && socks_ready(self.port);
        }
        if self.ready {
            if self.engine == Engine::Flux {
                Status::FluxReady
            } else {
                Status::TrustReady
            }
        } else if self.start.elapsed() > Duration::from_secs(25) {
            Status::TimedOut
        } else {
            Status::Starting
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn socks_ready(port: u16) -> bool {
    let to = Some(Duration::from_millis(120));
    let attempt = || -> std::io::Result<bool> {
        let mut s = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), to.unwrap())?;
        s.set_read_timeout(to)?;
        s.set_write_timeout(to)?;
        s.write_all(&[5, 1, 0])?;
        let mut reply = [0; 2];
        s.read_exact(&mut reply)?;
        Ok(reply == [5, 0])
    };
    attempt().unwrap_or(false)
}

#[cfg(windows)]
struct Job(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Job {
    fn new() -> std::io::Result<Self> {
        use windows_sys::Win32::System::JobObjects::*;
        let h = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if h.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let job = Self(h);
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe {
            SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&info) as u32,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(job)
    }
    fn attach(&self, child: &Child) -> std::io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        if unsafe { AssignProcessToJobObject(self.0, child.as_raw_handle()) } == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}
#[cfg(windows)]
impl Drop for Job {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn profile(engine: Engine) -> Profile<'static> {
        Profile {
            engine,
            endpoint: "127.0.0.1:443",
            hostname: "vpn.example.org",
            login: "test",
            password: "p\"\\w",
            sni: "edge.example.org",
            tls: "firefox",
            protocol: "http2",
            key: "0123456789012345678901234567890123456789012345678901234567890123",
            certificate: "",
        }
    }
    #[test]
    fn trust_config_uses_pinned_proxy_and_cert_checks() {
        let p = profile(Engine::Trust);
        let raw = p.config(1081).unwrap();
        let data = raw.parse::<toml::Table>().unwrap();
        assert_eq!(data["endpoint"]["password"].as_str(), Some(p.password));
        assert_eq!(data["endpoint"]["custom_sni"].as_str(), Some(p.sni));
        assert_eq!(data["endpoint"]["tls_profile"].as_str(), Some(p.tls));
        assert_eq!(data["endpoint"]["skip_verification"].as_bool(), Some(false));
        assert_eq!(
            data["listener"]["socks"]["address"].as_str(),
            Some("127.0.0.1:1081")
        );
    }
    #[test]
    fn invalid_input_is_rejected() {
        let mut p = profile(Engine::Flux);
        for bad in [
            "evil:0",
            "a:8888888",
            "a\nRole=exit:42",
            "a..b:42",
            "-a:42",
            "a:12/",
        ] {
            p.endpoint = bad;
            assert!(p.config(1081).is_err(), "{bad}");
        }
        p.endpoint = "[::1]:443";
        assert!(p.config(1081).is_ok());
        p.key = "bad";
        assert!(p.config(1081).is_err());
    }
    #[test]
    fn modified_engine_is_never_started() {
        let p = profile(Engine::Flux);
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(binary_spec(Engine::Flux).0), b"dummy").unwrap();
        assert!(
            Session::start(&p, d.path(), 0)
                .err()
                .unwrap()
                .contains("Контрольная сумма")
        );
    }
}
