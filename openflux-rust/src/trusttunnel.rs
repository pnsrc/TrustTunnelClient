//! TrustTunnel v1 over TLS + HTTP/2. TCP SOCKS5 with endpoint-side name resolution.
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use h2::{RecvStream, SendStream, client::SendRequest};
use http::{HeaderValue, Method, Request, StatusCode, Uri, header};
use rustls::client::{
    WebPkiServerVerifier,
    danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering::Relaxed},
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Notify, Semaphore},
    time,
};
use zeroize::Zeroizing;

const HEALTH: &str = "_check";
const HANDSHAKE: Duration = Duration::from_secs(8);
const MAX_STREAMS: usize = 64;
const SOCKS_TTL: Duration = Duration::from_secs(12);

pub struct TrustConfig {
    pub endpoint: String,
    pub hostname: String,
    pub sni: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub pem: String,
}

#[derive(Debug)]
pub enum Failure {
    Io(io::Error),
    Timeout,
    Cert,
    Auth,
    Protocol,
    Cancelled,
    Configuration,
}
impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<h2::Error> for Failure {
    fn from(_: h2::Error) -> Self {
        Self::Protocol
    }
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Io(_) => "TrustTunnel I/O failed",
            Self::Timeout => "TrustTunnel timed out",
            Self::Cert => "TLS verification or negotiation failed",
            Self::Auth => "TrustTunnel rejected the credentials",
            Self::Protocol => "TrustTunnel HTTP/2 session failed",
            Self::Cancelled => "Stopped",
            Self::Configuration => "Invalid TrustTunnel configuration",
        })
    }
}

fn server_name(s: &str) -> Result<ServerName<'static>, Failure> {
    ServerName::try_from(s.to_owned()).map_err(|_| Failure::Configuration)
}

#[derive(Debug)]
struct VerifyName {
    inner: Arc<WebPkiServerVerifier>,
    name: ServerName<'static>,
}
impl ServerCertVerifier for VerifyName {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _sni: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end, intermediates, &self.name, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(msg, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(msg, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn tls(config: &TrustConfig) -> Result<(Arc<ClientConfig>, ServerName<'static>), Failure> {
    let identity = server_name(&config.hostname)?;
    let announced = if config.sni.is_empty() {
        identity.clone()
    } else {
        let n = server_name(&config.sni)?;
        if !matches!(n, ServerName::DnsName(_)) {
            return Err(Failure::Configuration);
        }
        n
    };
    let mut store = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    store.add_parsable_certificates(native.certs);
    if !config.pem.is_empty() {
        let certs = rustls_pemfile::certs(&mut config.pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Failure::Cert)?;
        if certs.is_empty() {
            return Err(Failure::Cert);
        }
        for cert in certs {
            store.add(cert).map_err(|_| Failure::Cert)?;
        }
    }
    if store.is_empty() {
        return Err(Failure::Cert);
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider.clone())
        .build()
        .map_err(|_| Failure::Cert)?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| Failure::Cert)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(VerifyName {
            inner: verifier,
            name: identity,
        }))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok((Arc::new(config), announced))
}

fn auth(config: &TrustConfig) -> Result<HeaderValue, Failure> {
    let s = Zeroizing::new(format!("{}:{}", config.username, config.password.as_str()));
    let encoded = Zeroizing::new(format!("Basic {}", STANDARD.encode(s.as_bytes())));
    let mut header = HeaderValue::from_str(&encoded).map_err(|_| Failure::Configuration)?;
    header.set_sensitive(true);
    Ok(header)
}

async fn open(
    sender: SendRequest<Bytes>,
    credential: &HeaderValue,
    authority: &str,
    finish: bool,
) -> Result<(RecvStream, SendStream<Bytes>), Failure> {
    let uri = Uri::builder()
        .authority(authority)
        .build()
        .map_err(|_| Failure::Configuration)?;
    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .header(header::PROXY_AUTHORIZATION, credential.clone())
        .header(
            header::USER_AGENT,
            concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION")),
        )
        .body(())
        .map_err(|_| Failure::Protocol)?;
    let (response, tx) = sender.ready().await?.send_request(request, finish)?;
    let response = response.await?;
    match response.status() {
        StatusCode::OK => Ok((response.into_body(), tx)),
        StatusCode::PROXY_AUTHENTICATION_REQUIRED => Err(Failure::Auth),
        _ => Err(Failure::Protocol),
    }
}
async fn stopped(stop: &AtomicBool) {
    while !stop.load(Relaxed) {
        time::sleep(Duration::from_millis(40)).await;
    }
}
async fn check(sender: SendRequest<Bytes>, credential: &HeaderValue) -> Result<(), Failure> {
    let (_body, mut tx) = open(sender, credential, HEALTH, false).await?;
    // The health authority only needs a response status; return peer resources promptly.
    let _ = tx.send_data(Bytes::new(), true);
    Ok(())
}

pub fn serve(
    config: TrustConfig,
    port: u16,
    stop: &AtomicBool,
    on_ready: impl FnOnce(),
) -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run(config, port, stop, on_ready))
}

async fn run(
    config: TrustConfig,
    port: u16,
    stop: &AtomicBool,
    on_ready: impl FnOnce(),
) -> Result<(), Failure> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let credential = auth(&config)?;
    let (tls, sni) = tls(&config)?;
    let (sender, connection) = tokio::select! {
        _=stopped(stop)=>return Err(Failure::Cancelled),
        result=time::timeout(HANDSHAKE,async {
            let tcp=TcpStream::connect(&config.endpoint).await?;
            tcp.set_nodelay(true)?;
            let tcp=tokio_rustls::TlsConnector::from(tls).connect(sni,tcp).await.map_err(|_|Failure::Cert)?;
            if tcp.get_ref().1.alpn_protocol()!=Some(b"h2"){return Err(Failure::Protocol);}
            let result=h2::client::handshake(tcp).await?;
            Ok::<_,Failure>(result)
        })=>result.map_err(|_|Failure::Timeout)??,
    };
    drop(config);
    let mut session = tokio::spawn(connection);
    let result = tokio::select! {
        _=stopped(stop)=>Err(Failure::Cancelled),
        _=&mut session=>Err(Failure::Protocol),
        r=time::timeout(HANDSHAKE,check(sender.clone(),&credential))=>r.map_err(|_|Failure::Timeout).and_then(|r|r)
    };
    if let Err(e) = result {
        session.abort();
        return Err(e);
    }
    on_ready();
    let slots = Arc::new(Semaphore::new(MAX_STREAMS));
    let rejected = Arc::new(Notify::new());
    let mut health = time::interval(Duration::from_secs(30));
    health.tick().await;
    let mut checks = tokio::task::JoinSet::new();
    let result = loop {
        tokio::select! {
            _=stopped(stop)=>break Ok(()),
            _=&mut session=>break Err(Failure::Protocol),
            _=rejected.notified()=>break Err(Failure::Auth),
            Some(done)=checks.join_next(),if !checks.is_empty()=>{
                match done {Ok(Ok(()))=>{},Ok(Err(e))=>break Err(e),Err(_)=>break Err(Failure::Protocol)}
            }
            _=health.tick()=>{
                if checks.is_empty(){
                    let requester=sender.clone();let key=credential.clone();
                    checks.spawn(async move{time::timeout(HANDSHAKE,check(requester,&key)).await.map_err(|_|Failure::Timeout)?});
                }
            }
            a=listener.accept()=>{
                let (s,_)=match a { Ok(a)=>a,Err(e)=>break Err(e.into())};
                let Ok(slot)=slots.clone().try_acquire_owned() else {continue;};
                let request=sender.clone();
                let auth=credential.clone();
                let signal=rejected.clone();
                tokio::spawn(async move{
                    let _slot=slot;
                    if matches!(socks(s,request,auth).await,Err(Failure::Auth)){signal.notify_one();}
                });
            }
        }
    };
    session.abort();
    result
}

async fn destination(socket: &mut TcpStream) -> io::Result<String> {
    let mut header = [0; 2];
    socket.read_exact(&mut header).await?;
    if header[0] != 5 || header[1] == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut methods = vec![0; header[1] as usize];
    socket.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        socket.write_all(&[5, 255]).await?;
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    socket.write_all(&[5, 0]).await?;
    let mut head = [0; 4];
    socket.read_exact(&mut head).await?;
    if head[0] != 5 || head[2] != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if head[1] != 1 {
        reply(socket, 7).await?;
        return Err(io::ErrorKind::Unsupported.into());
    }
    let host = match head[3] {
        1 => {
            let mut b = [0; 4];
            socket.read_exact(&mut b).await?;
            IpAddr::from(b).to_string()
        }
        4 => {
            let mut b = [0; 16];
            socket.read_exact(&mut b).await?;
            format!("[{}]", Ipv6Addr::from(b))
        }
        3 => {
            let n = socket.read_u8().await? as usize;
            let mut b = vec![0; n];
            socket.read_exact(&mut b).await?;
            let s = String::from_utf8(b).map_err(|_| io::ErrorKind::InvalidData)?;
            if !valid_domain(&s) {
                reply(socket, 8).await?;
                return Err(io::ErrorKind::InvalidData.into());
            }
            s
        }
        _ => {
            reply(socket, 8).await?;
            return Err(io::ErrorKind::Unsupported.into());
        }
    };
    let port = socket.read_u16().await?;
    if port == 0 {
        reply(socket, 8).await?;
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(format!("{host}:{port}"))
}

pub fn valid_domain(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.as_bytes()[0].is_ascii_alphanumeric()
                && l.as_bytes()[l.len() - 1].is_ascii_alphanumeric()
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub fn valid_endpoint(s: &str) -> bool {
    s.parse::<SocketAddr>().is_ok_and(|a| a.port() != 0)
        || s.rsplit_once(':').is_some_and(|(host, port)| {
            valid_domain(host) && matches!(port.parse::<u16>(), Ok(1..=65535))
        })
}

async fn reply(s: &mut TcpStream, code: u8) -> io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}
async fn socks(
    mut socket: TcpStream,
    sender: SendRequest<Bytes>,
    credential: HeaderValue,
) -> Result<(), Failure> {
    let dest = time::timeout(SOCKS_TTL, destination(&mut socket))
        .await
        .map_err(|_| Failure::Timeout)??;
    let result = time::timeout(SOCKS_TTL, open(sender, &credential, &dest, false)).await;
    let (mut rx, mut tx) = match result {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            let _ = reply(&mut socket, if matches!(e, Failure::Auth) { 2 } else { 5 }).await;
            return Err(e);
        }
        Err(_) => {
            let _ = reply(&mut socket, 6).await;
            return Err(Failure::Timeout);
        }
    };
    reply(&mut socket, 0).await?;
    let (mut client_read, mut client_write) = socket.split();
    let write = async {
        let mut slab = [0; 16384];
        loop {
            let n = client_read.read(&mut slab).await?;
            if n == 0 {
                tx.send_data(Bytes::new(), true)?;
                return Ok::<_, Failure>(());
            }
            let mut p = 0;
            while p < n {
                tx.reserve_capacity(n - p);
                let mut room = tx.capacity();
                if room == 0 {
                    room = std::future::poll_fn(|cx| tx.poll_capacity(cx))
                        .await
                        .transpose()?
                        .ok_or(Failure::Protocol)?;
                }
                if room == 0 {
                    continue;
                }
                let end = (p + room).min(n);
                tx.send_data(Bytes::copy_from_slice(&slab[p..end]), false)?;
                p = end;
            }
        }
    };
    let read = async {
        while let Some(data) = rx.data().await {
            let data = data?;
            client_write.write_all(&data).await?;
            rx.flow_control().release_capacity(data.len())?;
        }
        client_write.shutdown().await?;
        Ok::<_, Failure>(())
    };
    tokio::try_join!(write, read)?;
    Ok(())
}
