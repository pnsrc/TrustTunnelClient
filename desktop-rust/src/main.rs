#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod win;

#[cfg(windows)]
fn main() {
    win::run()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("FireTunnel desktop uses the Windows native UI.");
}
