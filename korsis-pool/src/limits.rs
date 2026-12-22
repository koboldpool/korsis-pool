//! Connection limits (22 Dec 2026): so one address, or a flood, cannot use up the pool's threads.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{self, Read};
use std::net::{IpAddr, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Open miner connections, all ports together.
pub const MAX_CONNS: usize = 2048;
/// Open connections from one IP (farms and rental proxies share one). This PC (127.0.0.1) is not limited.
pub const MAX_PER_IP: usize = 256;
/// A connection that has not logged in after this long is closed.
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(60);
/// Longest one write to a miner may take.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
pub struct Conns {
    /// (all, per IP)
    open: Mutex<(usize, HashMap<IpAddr, usize>)>,
    logged: Mutex<Option<Instant>>,
}

/// The process-wide counter every stratum port admits through.
pub fn conns() -> &'static Arc<Conns> {
    static CONNS: OnceLock<Arc<Conns>> = OnceLock::new();
    CONNS.get_or_init(Default::default)
}

/// One admitted connection; dropping it frees the place.
pub struct Slot {
    conns: Arc<Conns>,
    ip: IpAddr,
}

impl Conns {
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<Slot, &'static str> {
        let mut g = self.open.lock().unwrap();
        if g.0 >= MAX_CONNS {
            return Err("the pool has too many connections");
        }
        if !ip.is_loopback() && g.1.get(&ip).copied().unwrap_or(0) >= MAX_PER_IP {
            return Err("too many connections from this address");
        }
        g.0 += 1;
        *g.1.entry(ip).or_insert(0) += 1;
        Ok(Slot { conns: self.clone(), ip })
    }

    /// True at most once a minute, so refusals do not fill the log.
    pub fn log_due(&self) -> bool {
        let mut last = self.logged.lock().unwrap();
        if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
            return false;
        }
        *last = Some(Instant::now());
        true
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut g = self.conns.open.lock().unwrap();
        g.0 -= 1;
        if let Some(n) = g.1.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                g.1.remove(&self.ip);
            }
        }
    }
}

/// A miner's socket for reading: until `logged_in` it must finish before the login deadline (sending a byte now and
/// then does not extend it); after that only the usual idle timeout applies.
pub struct LoginReader {
    stream: TcpStream,
    deadline: Option<Instant>,
    idle: Duration,
}

impl LoginReader {
    pub fn new(stream: TcpStream, idle: Duration) -> Self {
        Self::with_login_timeout(stream, idle, LOGIN_TIMEOUT)
    }

    pub fn with_login_timeout(stream: TcpStream, idle: Duration, login: Duration) -> Self {
        LoginReader { stream, deadline: Some(Instant::now() + login), idle }
    }

    pub fn logged_in(&mut self) {
        if self.deadline.take().is_some() {
            let _ = self.stream.set_read_timeout(Some(self.idle));
        }
    }

    /// True when the connection ran out of time without logging in.
    pub fn login_expired(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

impl Read for LoginReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(d) = self.deadline {
            let left = d.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.stream.set_read_timeout(Some(left.min(self.idle)))?;
        }
        self.stream.read(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    #[test]
    fn per_ip_and_total_caps() {
        let c = Arc::new(Conns::default());
        let a: IpAddr = "203.0.113.7".parse().unwrap();
        let mut held: Vec<Slot> = (0..MAX_PER_IP).map(|_| c.admit(a).ok().unwrap()).collect();
        assert!(c.admit(a).is_err());
        assert!(c.admit("203.0.113.8".parse().unwrap()).is_ok());
        held.pop();
        assert!(c.admit(a).is_ok(), "a closed connection frees its place");
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        held.extend((0..MAX_PER_IP + 50).map(|_| c.admit(local).ok().unwrap()));
        while held.len() < MAX_CONNS {
            held.push(c.admit(local).ok().unwrap());
        }
        assert_eq!(c.admit(local).err(), Some("the pool has too many connections"));
        drop(held);
        assert_eq!(c.open.lock().unwrap().0, 0);
        assert!(c.open.lock().unwrap().1.is_empty());
    }

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (c, l.accept().unwrap().0)
    }

    #[test]
    fn no_login_closes_even_when_bytes_keep_coming() {
        let (mut client, server) = pair();
        let t = std::thread::spawn(move || {
            for _ in 0..40 {
                if client.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let start = Instant::now();
        let mut r = BufReader::new(LoginReader::with_login_timeout(server, Duration::from_secs(30), Duration::from_millis(400)));
        let mut line = String::new();
        assert!(r.read_line(&mut line).is_err());
        assert!(r.get_ref().login_expired());
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
        drop(r);
        t.join().unwrap();
    }

    #[test]
    fn a_logged_in_miner_keeps_the_idle_timeout() {
        let (mut client, server) = pair();
        let mut r = BufReader::new(LoginReader::with_login_timeout(server, Duration::from_secs(30), Duration::from_millis(100)));
        r.get_mut().logged_in();
        std::thread::sleep(Duration::from_millis(300));
        client.write_all(b"ping\n").unwrap();
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert_eq!(line, "ping\n");
        assert!(!r.get_ref().login_expired());
    }
}
