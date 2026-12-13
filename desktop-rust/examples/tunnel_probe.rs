// Test entry point: use only with local fixtures. Secret arrives over stdin.
use firetunnel_rust::{Engine, Profile, Session, Status};
use std::{
    io::{self, BufRead, Write},
    path::PathBuf,
    thread::sleep,
    time::Duration,
};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut input = io::stdin().lock().lines();
    let key = input.next().expect("secret line").expect("read secret");
    let flux = args[0] == "flux";
    let cert = args
        .get(4)
        .map(std::fs::read_to_string)
        .transpose()
        .unwrap()
        .unwrap_or_default();
    let profile = Profile {
        engine: if flux { Engine::Flux } else { Engine::Trust },
        endpoint: &args[2],
        hostname: "vpn.example.org",
        login: "test",
        password: &key,
        sni: "vpn.example.org",
        tls: "firefox",
        protocol: "http2",
        key: &key,
        certificate: &cert,
    };
    let mut session = Session::start(&profile, &PathBuf::from(&args[1]), args[3].parse().unwrap())
        .expect("launch engine");
    loop {
        match session.status() {
            Status::Starting => sleep(Duration::from_millis(100)),
            Status::FluxReady | Status::TrustReady => break,
            status => {
                eprintln!("{status:?}");
                std::process::exit({
                    drop(session);
                    2
                });
            }
        }
    }
    println!("READY");
    io::stdout().flush().unwrap();
    let _ = input.next(); // drop on stdin EOF or any following line
}
