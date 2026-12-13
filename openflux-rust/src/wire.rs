//! Strict OpenFlux negotiation v1 over the direct TCP carrier.
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"OFN\x01";
const HEAD_TX: &[u8] = b"OFX\x01\x00";
const HEAD_RX: &[u8] = b"OFX\x01\x01";
const HEADER: usize = 78;
const MTU: usize = 1400;
const CAP_TCP: u32 = 3;
const ALLOWED_CAPS: u32 = 0x17;
const REPLAY: usize = 4096;
const MAX_BATCH: usize = 1 << 20;
const WINDOWS_LIMIT: usize = 8 << 20;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

struct Crypto {
    send: Aes256Gcm,
    recv: Aes256Gcm,
    nonces: HashSet<[u8; 12]>,
    fifo: VecDeque<[u8; 12]>,
}

impl Crypto {
    fn new(secret: &[u8], context: &str) -> io::Result<Self> {
        if secret.len() != 64 || !secret.iter().all(u8::is_ascii_hexdigit) {
            return Err(invalid("Expected a 64-digit shared hex key"));
        }
        let salt = Sha256::digest(
            [
                b"OpenFlux encrypted transport v1\0".as_slice(),
                context.as_bytes(),
            ]
            .concat(),
        );
        let params =
            scrypt::Params::new(15, 8, 1, 32).map_err(|_| invalid("Invalid scrypt parameters"))?;
        let mut master = Zeroizing::new([0u8; 32]);
        scrypt::scrypt(secret, &salt, &params, &mut *master)
            .map_err(|_| invalid("Key derivation failed"))?;
        let derive = |direction: &[u8]| {
            let mut mac =
                <Hmac<Sha256> as Mac>::new_from_slice(master.as_ref()).expect("32-byte HMAC key");
            mac.update(b"OpenFlux direction v1\0");
            mac.update(direction);
            let mut key = mac.finalize().into_bytes();
            let cipher = Aes256Gcm::new(&key);
            use zeroize::Zeroize;
            key.as_mut_slice().zeroize();
            cipher
        };
        Ok(Self {
            send: derive(b"client-to-exit"),
            recv: derive(b"exit-to-client"),
            nonces: HashSet::new(),
            fifo: VecDeque::new(),
        })
    }

    fn seal(&self, envelope: &[u8]) -> io::Result<Vec<u8>> {
        let mut nonce = [0; 12];
        getrandom::fill(&mut nonce).map_err(|_| invalid("System random source failed"))?;
        let mut frame = vec![2, 0];
        let length = u16::try_from(envelope.len()).map_err(|_| invalid("Oversized envelope"))?;
        frame.extend(length.to_be_bytes());
        frame.extend_from_slice(envelope);
        let sealed = self
            .send
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &frame,
                    aad: HEAD_TX,
                },
            )
            .map_err(|_| invalid("Encryption failed"))?;
        let mut out = Vec::with_capacity(2 + HEAD_TX.len() + nonce.len() + sealed.len());
        let length = u16::try_from(HEAD_TX.len() + nonce.len() + sealed.len())
            .map_err(|_| invalid("Oversized carrier record"))?;
        out.extend(length.to_be_bytes());
        out.extend(HEAD_TX);
        out.extend(nonce);
        out.extend(sealed);
        Ok(out)
    }

    fn open(&mut self, record: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if record.len() < 33 || &record[..5] != HEAD_RX {
            return Ok(None);
        }
        let nonce: [u8; 12] = record[5..17].try_into().unwrap();
        if self.nonces.contains(&nonce) {
            return Ok(None);
        }
        let Ok(payload) = self.recv.decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &record[17..],
                aad: HEAD_RX,
            },
        ) else {
            return Ok(None);
        };
        self.nonces.insert(nonce);
        self.fifo.push_back(nonce);
        if self.fifo.len() > REPLAY {
            self.nonces.remove(&self.fifo.pop_front().unwrap());
        }
        Ok(Some(payload))
    }
}

fn check_zstd_header(data: &[u8]) -> io::Result<()> {
    if data.len() < 6 || data[..4] != [0x28, 0xb5, 0x2f, 0xfd] || data[4] & 0x1b != 0 {
        return Err(invalid("Invalid Zstandard frame or unsupported dictionary"));
    }
    let spec = data[4];
    let limit = WINDOWS_LIMIT as u64;
    let size = if spec & 0x20 != 0 {
        let n = 1usize << (spec >> 6);
        if data.len() < 5 + n {
            return Err(invalid("Short Zstandard frame size"));
        }
        let mut raw = [0; 8];
        raw[..n].copy_from_slice(&data[5..5 + n]);
        u64::from_le_bytes(raw) + if n == 2 { 256 } else { 0 }
    } else {
        let d = data[5];
        let base = 1u64 << (10 + (d >> 3));
        base + (base / 8) * (d & 7) as u64
    };
    if size > limit {
        return Err(invalid("Zstandard window exceeds limit"));
    }
    Ok(())
}

fn batch(frame: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    if frame.len() < 2 || frame[0] != 2 || frame[1] > 1 {
        return Err(invalid("Unsupported batch"));
    }
    let body;
    let input = if frame[1] == 1 {
        // Check the window before decoder allocation; bounding decompressed output alone is insufficient.
        check_zstd_header(&frame[2..])?;
        let d = ruzstd::decoding::StreamingDecoder::new(&frame[2..])
            .map_err(|_| invalid("Invalid compressed frame"))?;
        let mut out = Vec::new();
        d.take(MAX_BATCH as u64 + 1).read_to_end(&mut out)?;
        body = out;
        &body
    } else {
        &frame[2..]
    };
    if input.len() > MAX_BATCH {
        return Err(invalid("Oversized batch"));
    }
    let mut remaining = input;
    let mut pkts = Vec::new();
    while !remaining.is_empty() {
        if remaining.len() < 2 || pkts.len() == 1024 {
            return Err(invalid("Invalid batch records"));
        }
        let len = u16::from_be_bytes(remaining[..2].try_into().unwrap()) as usize;
        if len < HEADER || len > remaining.len() - 2 {
            return Err(invalid("Truncated envelope"));
        }
        pkts.push(remaining[2..2 + len].to_vec());
        remaining = &remaining[2 + len..];
    }
    Ok(pkts)
}

pub struct Wire {
    stream: TcpStream,
    crypto: Crypto,
    local: [u8; 32],
    peer: [u8; 32],
    mtu: usize,
    ready: bool,
    queue: Vec<u8>,
    sequence: u64,
    highest: u64,
    seen: HashSet<u64>,
    last_ping: Instant,
    last_good: Instant,
}

impl Wire {
    pub fn connect(
        address: &str,
        secret: &[u8],
        context: &str,
        stop: &AtomicBool,
    ) -> io::Result<Self> {
        let cancelled = || io::Error::new(io::ErrorKind::Interrupted, "Connection cancelled");
        let addr = address
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| invalid("Missing exit address"))?;
        if stop.load(Relaxed) {
            return Err(cancelled());
        }
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
        if stop.load(Relaxed) {
            return Err(cancelled());
        }
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_millis(12)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        let mut local = [0; 32];
        getrandom::fill(&mut local).map_err(|_| invalid("System random source failed"))?;
        let mut w = Self {
            stream,
            crypto: Crypto::new(secret, context)?,
            local,
            peer: [0; 32],
            mtu: MTU,
            ready: false,
            queue: Vec::new(),
            sequence: 0,
            highest: 0,
            seen: HashSet::new(),
            last_ping: Instant::now(),
            last_good: Instant::now(),
        };
        w.hello()?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut resend = Instant::now() + Duration::from_secs(1);
        while !w.ready {
            if stop.load(Relaxed) {
                return Err(cancelled());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "OpenFlux did not authenticate the exit",
                ));
            }
            w.poll()?;
            if !w.ready && Instant::now() >= resend {
                w.hello()?;
                resend = Instant::now() + Duration::from_secs(1);
            }
        }
        Ok(w)
    }

    fn envelope(&self, kind: u8, tail: [u8; 8], packet: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(HEADER + packet.len());
        v.extend(MAGIC);
        v.extend([kind, 0]);
        v.extend(self.local);
        v.extend(self.peer);
        v.extend(tail);
        v.extend(packet);
        v
    }

    fn send(&mut self, env: Vec<u8>) -> io::Result<()> {
        self.stream.write_all(&self.crypto.seal(&env)?)
    }

    fn hello(&mut self) -> io::Result<()> {
        let mut tail = [0; 8];
        tail[..4].copy_from_slice(&CAP_TCP.to_be_bytes());
        tail[4..6].copy_from_slice(&(MTU as u16).to_be_bytes());
        tail[6] = u8::from(self.ready);
        self.send(self.envelope(1, tail, &[]))
    }

    fn control(&mut self, kind: u8) -> io::Result<()> {
        let mut tail = [0; 8];
        tail[0] = kind;
        self.send(self.envelope(3, tail, &[]))
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    pub fn send_ip(&mut self, pkt: &[u8]) -> io::Result<()> {
        if !self.ready || !valid_ip(pkt, self.mtu) {
            return Err(invalid("Invalid outbound IPv4 packet"));
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("Sequence exhausted"))?;
        self.send(self.envelope(2, self.sequence.to_be_bytes(), pkt))
    }

    fn on_packet(&mut self, pkt: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if &pkt[..4] != MAGIC || pkt[5] != 1 || pkt[6..38] == [0; 32] {
            return Ok(None);
        }
        let from: [u8; 32] = pkt[6..38].try_into().unwrap();
        let echo = pkt[38..70] == self.local;
        if pkt[4] == 1 {
            let caps = u32::from_be_bytes(pkt[70..74].try_into().unwrap());
            let mtu = u16::from_be_bytes(pkt[74..76].try_into().unwrap()) as usize;
            if pkt.len() != HEADER
                || caps & CAP_TCP != CAP_TCP
                || caps & !ALLOWED_CAPS != 0
                || !(1280..=65000).contains(&mtu)
                || pkt[76] > 1
                || pkt[77] != 0
            {
                return Ok(None);
            }
            if self.ready {
                if from == self.peer && echo && self.mtu == mtu.min(MTU) {
                    self.last_good = Instant::now();
                    if pkt[76] == 0 {
                        self.hello()?;
                    }
                }
            } else if echo {
                self.peer = from;
                self.ready = true;
                self.mtu = mtu.min(MTU);
                self.last_good = Instant::now();
                self.hello()?;
            } else if pkt[38..70] == [0; 32] {
                self.peer = from;
                self.hello()?;
            }
            return Ok(None);
        }
        if !self.ready || !echo || from != self.peer {
            return Ok(None);
        }
        if pkt[4] == 3 && pkt.len() == HEADER && pkt[71..78] == [0; 7] {
            match pkt[70] {
                0x20 => {
                    self.last_good = Instant::now();
                    self.control(0x21)?;
                }
                0x21 => self.last_good = Instant::now(),
                _ => {}
            }
        } else if pkt[4] == 2 && valid_ip(&pkt[78..], self.mtu) {
            let seq = u64::from_be_bytes(pkt[70..78].try_into().unwrap());
            if seq == 0
                || seq <= self.highest.saturating_sub(REPLAY as u64)
                || !self.seen.insert(seq)
            {
                return Ok(None);
            }
            if seq > self.highest {
                const W: u64 = REPLAY as u64;
                let old = self.highest.saturating_sub(W);
                let new = seq.saturating_sub(W);
                if new - old > W {
                    self.seen.retain(|n| *n > new);
                } else {
                    for n in old + 1..=new {
                        self.seen.remove(&n);
                    }
                }
                self.highest = seq;
            }
            self.last_good = Instant::now();
            return Ok(Some(pkt[78..].to_vec()));
        }
        Ok(None)
    }

    pub fn poll(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let mut received = [0; 16384];
        match self.stream.read(&mut received) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "OpenFlux carrier closed",
                ));
            }
            Ok(n) => self.queue.extend_from_slice(&received[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
        let mut result = Vec::new();
        while self.queue.len() >= 2 {
            let len = u16::from_be_bytes(self.queue[..2].try_into().unwrap()) as usize;
            if len == 0 {
                return Err(invalid("Empty carrier record"));
            }
            if self.queue.len() < len + 2 {
                break;
            }
            let record = self.queue.drain(..len + 2).collect::<Vec<_>>();
            if let Some(frame) = self.crypto.open(&record[2..])? {
                for env in batch(&frame)? {
                    if let Some(pkt) = self.on_packet(&env)? {
                        if result.len() >= 1024 {
                            return Err(invalid("Carrier burst exceeds receive queue"));
                        }
                        result.push(pkt);
                    }
                }
            }
        }
        if self.ready && self.last_ping.elapsed() >= Duration::from_secs(10) {
            self.control(0x20)?;
            self.last_ping = Instant::now();
        }
        if self.ready && self.last_good.elapsed() >= Duration::from_secs(35) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Authenticated exit stopped responding",
            ));
        }
        Ok(result)
    }
}

fn valid_ip(pkt: &[u8], mtu: usize) -> bool {
    pkt.len() >= 20
        && pkt.len() <= mtu
        && pkt[0] >> 4 == 4
        && pkt[9] == 6
        && (20..=pkt.len()).contains(&((pkt[0] & 15) as usize * 4))
        && u16::from_be_bytes([pkt[2], pkt[3]]) as usize == pkt.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_bad_framing() {
        assert!(batch(&[1, 0]).is_err());
        assert!(batch(&[2, 0, 0, 78]).is_err());
        assert!(batch(&[2, 0, 0, 0]).is_err());
        let mut frame = vec![2, 0, 0, 78];
        frame.extend([0u8; 78]);
        assert_eq!(batch(&frame).unwrap(), vec![vec![0; 78]]);
    }
    #[test]
    fn rejects_large_zstd_windows_before_allocation() {
        assert!(check_zstd_header(&[0x28, 0xb5, 0x2f, 0xfd, 0, 255]).is_err());
        assert!(check_zstd_header(&[0x28, 0xb5, 0x2f, 0xfd, 0x20, 17]).is_ok());
        assert!(check_zstd_header(&[0x28, 0xb5, 0x2f, 0xfd, 0x21, 17]).is_err());
    }
    #[test]
    fn key_must_be_full_hex() {
        assert!(Crypto::new(b"short", "http://#").is_err());
        assert!(Crypto::new(&[b'z'; 64], "http://#").is_err());
    }
}
