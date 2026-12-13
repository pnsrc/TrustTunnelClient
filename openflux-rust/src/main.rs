use openflux_rust::{DEFAULT_CONTEXT, Tunnel};

use std::io::{self, BufRead, Read};
use std::sync::atomic::AtomicBool;
use zeroize::Zeroizing;

fn run() -> io::Result<()> {
    let a: Vec<_> = std::env::args().skip(1).collect();
    if !(2..=3).contains(&a.len()) {
        return Err(io::Error::other(
            "Usage: openflux-rust EXIT:PORT LOCAL_SOCKS_PORT [CONTEXT]. Supply the shared key on stdin.",
        ));
    }
    let port = a[1]
        .parse()
        .map_err(|_| io::Error::other("Invalid local port"))?;
    let context = a.get(2).map(String::as_str).unwrap_or(DEFAULT_CONTEXT);
    if context.len() > 4096 {
        return Err(io::Error::other("Context too long"));
    }
    let mut secret = Zeroizing::new(Vec::new());
    io::stdin().lock().take(67).read_until(b'\n', &mut secret)?;
    if secret.last() == Some(&b'\n') {
        secret.pop();
    }
    if secret.last() == Some(&b'\r') {
        secret.pop();
    }
    let tunnel = Tunnel::connect(&a[0], port, &secret, context)?;
    drop(secret);
    println!("NATIVE_OPENFLUX_READY {}", tunnel.local_addr()?);
    tunnel.run(&AtomicBool::new(false))
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
