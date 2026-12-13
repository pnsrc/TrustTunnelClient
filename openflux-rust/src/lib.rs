mod desktop_ffi;
mod enrollment;
mod relay;
mod trusttunnel;
mod wire;

use std::io;
use std::net::TcpListener;
use std::sync::atomic::AtomicBool;

pub const DEFAULT_CONTEXT: &str = "http://#";
pub const DEFAULT_PROXY_PORT: u16 = 1081;

pub struct Tunnel {
    listener: TcpListener,
    carrier: wire::Wire,
}
impl Tunnel {
    pub fn connect(exit: &str, port: u16, secret: &[u8], context: &str) -> io::Result<Self> {
        Self::connect_cancellable(exit, port, secret, context, &AtomicBool::new(false))
    }
    fn connect_cancellable(
        exit: &str,
        port: u16,
        secret: &[u8],
        context: &str,
        stop: &AtomicBool,
    ) -> io::Result<Self> {
        if context.len() > 4096 || exit.len() > 300 {
            return Err(io::Error::other("Input too long"));
        }
        let listener = TcpListener::bind(relay::localhost(port))?;
        let carrier = wire::Wire::connect(exit, secret, context, stop)?;
        Ok(Self { listener, carrier })
    }
    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }
    pub fn run(self, stop: &AtomicBool) -> io::Result<()> {
        relay::serve(self.carrier, self.listener, stop)
    }
}
