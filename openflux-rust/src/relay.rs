use crate::wire::Wire;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{self, State},
    time::{Duration as StackDuration, Instant as StackInstant},
    wire::{HardwareAddress, IpCidr, Ipv4Address},
};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

const BUF: usize = 32768;
const MAX_CONNECTIONS: usize = 32;
const MAX_HANDSHAKES: Duration = Duration::from_secs(12);

struct IpDevice {
    mtu: usize,
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct IpRx(Vec<u8>);
struct IpTx<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for IpRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl TxToken for IpTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut bytes = vec![0; len];
        let r = f(&mut bytes);
        self.0.push_back(bytes);
        r
    }
}

impl Device for IpDevice {
    type RxToken<'a> = IpRx;
    type TxToken<'a> = IpTx<'a>;
    fn receive(&mut self, _: StackInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx.pop_front().map(|p| (IpRx(p), IpTx(&mut self.tx)))
    }
    fn transmit(&mut self, _: StackInstant) -> Option<Self::TxToken<'_>> {
        (self.tx.len() < 1024).then_some(IpTx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut cap = DeviceCapabilities::default();
        cap.medium = Medium::Ip;
        cap.max_transmission_unit = self.mtu;
        cap
    }
}

enum Stage {
    Greeting,
    Request,
    Dial(SocketHandle),
    Live(SocketHandle),
    Reject,
}
struct Flow {
    app: TcpStream,
    input: Vec<u8>,
    output: Vec<u8>,
    stage: Stage,
    age: Instant,
    app_eof: bool,
    shutdown_sent: bool,
}

impl Flow {
    fn new(app: TcpStream) -> Self {
        Self {
            app,
            input: Vec::new(),
            output: Vec::new(),
            stage: Stage::Greeting,
            age: Instant::now(),
            app_eof: false,
            shutdown_sent: false,
        }
    }
    fn handle(&self) -> Option<SocketHandle> {
        match self.stage {
            Stage::Dial(h) | Stage::Live(h) => Some(h),
            _ => None,
        }
    }
    fn response(&mut self, code: u8) {
        self.output.extend([5, code, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    fn step(
        &mut self,
        iface: &mut Interface,
        sockets: &mut SocketSet<'_>,
        next_port: &mut u16,
    ) -> io::Result<bool> {
        if !self.output.is_empty() {
            match self.app.write(&self.output) {
                Ok(0) => return Ok(false),
                Ok(n) => {
                    self.output.drain(..n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        if matches!(self.stage, Stage::Reject) {
            return Ok(!self.output.is_empty());
        }
        if !self.app_eof && self.input.len() < BUF {
            let mut slab = [0; 4096];
            let room = (BUF - self.input.len()).min(slab.len());
            match self.app.read(&mut slab[..room]) {
                Ok(0) => self.app_eof = true,
                Ok(n) => self.input.extend_from_slice(&slab[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        if matches!(self.stage, Stage::Greeting) && self.input.len() >= 2 {
            let methods = self.input[1] as usize;
            if self.input[0] != 5 || methods == 0 {
                return Ok(false);
            }
            if self.input.len() >= 2 + methods {
                let allowed = self.input[2..2 + methods].contains(&0);
                self.input.drain(..2 + methods);
                self.output.extend([5, if allowed { 0 } else { 255 }]);
                self.stage = if allowed {
                    Stage::Request
                } else {
                    Stage::Reject
                };
            }
        }
        if matches!(self.stage, Stage::Request) && self.input.len() >= 4 {
            match (self.input[0], self.input[1], self.input[2], self.input[3]) {
                (5, 1, 0, 1) if self.input.len() < 10 => {}
                (5, 1, 0, 1) => {
                    let ip =
                        Ipv4Addr::new(self.input[4], self.input[5], self.input[6], self.input[7]);
                    let port = u16::from_be_bytes([self.input[8], self.input[9]]);
                    self.input.drain(..10);
                    if port == 0
                        || ip.is_unspecified()
                        || ip.is_multicast()
                        || ip.is_broadcast()
                        || ip.is_loopback()
                    {
                        self.response(2);
                        self.stage = Stage::Reject;
                    } else {
                        let mut socket = tcp::Socket::new(
                            tcp::SocketBuffer::new(vec![0; BUF]),
                            tcp::SocketBuffer::new(vec![0; BUF]),
                        );
                        socket.set_timeout(Some(StackDuration::from_secs(90)));
                        let address = (
                            Ipv4Address::new(
                                ip.octets()[0],
                                ip.octets()[1],
                                ip.octets()[2],
                                ip.octets()[3],
                            ),
                            port,
                        );
                        let local = *next_port;
                        *next_port = if *next_port == 60999 {
                            49152
                        } else {
                            *next_port + 1
                        };
                        if socket.connect(iface.context(), address, local).is_ok() {
                            self.stage = Stage::Dial(sockets.add(socket));
                            self.age = Instant::now();
                        } else {
                            self.response(1);
                            self.stage = Stage::Reject;
                        }
                    }
                }
                (5, 1, 0, _) => {
                    self.response(8);
                    self.stage = Stage::Reject;
                } // IPv4 only; do not resolve domains outside the tunnel.
                (5, _, 0, _) => {
                    self.response(7);
                    self.stage = Stage::Reject;
                }
                _ => return Ok(false),
            }
        }
        match self.stage {
            Stage::Greeting | Stage::Request => {
                if self.app_eof || self.age.elapsed() > MAX_HANDSHAKES {
                    return Ok(false);
                }
            }
            Stage::Dial(handle) => {
                let socket = sockets.get_mut::<tcp::Socket>(handle);
                if matches!(socket.state(), State::Established | State::CloseWait) {
                    self.response(0);
                    self.stage = Stage::Live(handle);
                } else if socket.state() == State::Closed || self.age.elapsed() > MAX_HANDSHAKES {
                    socket.abort();
                    sockets.remove(handle);
                    self.response(5);
                    self.stage = Stage::Reject;
                }
            }
            Stage::Live(handle) => {
                let socket = sockets.get_mut::<tcp::Socket>(handle);
                if socket.can_send() && !self.input.is_empty() {
                    let n = socket.send_slice(&self.input).map_err(io::Error::other)?;
                    self.input.drain(..n);
                }
                if self.app_eof
                    && self.input.is_empty()
                    && matches!(socket.state(), State::Established | State::CloseWait)
                {
                    socket.close();
                }
                if socket.can_recv() && self.output.len() < BUF {
                    let mut slab = [0; 4096];
                    let room = (BUF - self.output.len()).min(slab.len());
                    let n = socket
                        .recv_slice(&mut slab[..room])
                        .map_err(io::Error::other)?;
                    self.output.extend_from_slice(&slab[..n]);
                }
                if !socket.may_recv() && self.output.is_empty() && !self.shutdown_sent {
                    let _ = self.app.shutdown(std::net::Shutdown::Write);
                    self.shutdown_sent = true;
                }
                if socket.state() == State::Closed && self.output.is_empty() {
                    return Ok(false);
                }
            }
            Stage::Reject => {}
        }
        Ok(true)
    }
}

pub fn serve(mut carrier: Wire, listener: TcpListener, stop: &AtomicBool) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let mut device = IpDevice {
        mtu: carrier.mtu(),
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let mut config = Config::new(HardwareAddress::Ip);
    let mut seed = [0; 8];
    getrandom::fill(&mut seed).map_err(io::Error::other)?;
    config.random_seed = u64::from_ne_bytes(seed);
    let clock = Instant::now();
    let now = || StackInstant::from_millis(clock.elapsed().as_millis() as i64);
    let mut port = 49152 + ((config.random_seed % 10000) as u16);
    let mut iface = Interface::new(config, &mut device, now());
    iface.update_ip_addrs(|addresses| {
        addresses
            .push(IpCidr::new(Ipv4Address::new(10, 10, 10, 2).into(), 24))
            .unwrap();
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 10, 10, 1))
        .map_err(io::Error::other)?;
    let mut sockets = SocketSet::new(Vec::new());
    let mut flows: Vec<Flow> = Vec::new();

    while !stop.load(Relaxed) {
        for _ in 0..MAX_CONNECTIONS {
            match listener.accept() {
                Ok((app, _)) => {
                    if flows.len() < MAX_CONNECTIONS {
                        app.set_nonblocking(true)?;
                        app.set_nodelay(true)?;
                        flows.push(Flow::new(app));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        device.rx.extend(carrier.poll()?);
        iface.poll(now(), &mut device, &mut sockets);
        let mut i = 0;
        while i < flows.len() {
            let keep = flows[i]
                .step(&mut iface, &mut sockets, &mut port)
                .unwrap_or(false);
            if keep {
                i += 1;
            } else {
                if let Some(h) = flows.swap_remove(i).handle() {
                    sockets.get_mut::<tcp::Socket>(h).abort();
                    iface.poll(now(), &mut device, &mut sockets);
                    sockets.remove(h);
                }
            }
        }
        iface.poll(now(), &mut device, &mut sockets);
        while let Some(packet) = device.tx.pop_front() {
            carrier.send_ip(&packet)?;
        }
    }
    Ok(())
}

pub fn localhost(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
}
