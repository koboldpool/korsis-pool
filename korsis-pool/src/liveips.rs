//! live-ips.json + tg-codes.json (prep 2026-12-17: own minimum payout, then Telegram linking "tglink").
//! The site checks a miner's "set my minimum payout" / "link Telegram" request against these files and never shows them.
//!
//! live-ips.json (same shape as the Epic pool's, plus "day"):
//!   {"updated": <unix ts>, "sessions": [{"addr", "ip"}], "day": [{"addr", "ip", "last"}]}
//!   sessions = address + IP pairs with an accepted share in the last 10 minutes (the payout-min check),
//!   day = the same over the last 24 h with the last share's time (the Telegram "rig IP" check).
//! tg-codes.json: {"updated": <unix ts>, "codes": [{"addr", "code", "ts"}]}
//!   = a miner put "tg=123456" in the password of a connection that then had an accepted share on addr (ts = that
//!   share). The Telegram bot gives the code; the site links the chat when it shows up here.
//!
//! Hooks: `start()` once; `login(addr, peer, password)` on every login/authorize (remembers or clears the code of that
//! connection); `seen(addr, peer)` on every accepted share. `peer` must be the same string in both ("ip:port" of the
//! connection). Files are written every 10 s (live-ips.json 0644, tg-codes.json 0600; tmp + rename), also when empty, so the site can tell "the pool
//! writes it" from "the pool is down". The password itself is never stored or logged, only the 6-digit code.
//! Only needs std and serde_json.

use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const WINDOW_SECS: u64 = 600;
pub const DAY_SECS: u64 = 86_400;
/// A confirmed code stays in tg-codes.json this long (the bot's codes are valid 15 minutes).
pub const CODE_SECS: u64 = 1_800;
/// A code from a login waits this long for the connection's first accepted share.
pub const PENDING_SECS: u64 = 1_800;
const WRITE_EVERY: Duration = Duration::from_secs(10);
const MAX_PAIRS: usize = 100_000;
const MAX_CODES: usize = 10_000;

static BOOK: Mutex<Option<HashMap<(String, IpAddr), u64>>> = Mutex::new(None);
/// (peer, address) -> (code, login time): codes waiting for an accepted share on that connection.
static PENDING: Mutex<Option<HashMap<(String, String), (String, u64)>>> = Mutex::new(None);
/// (address, code) -> time of the accepted share that confirmed it.
static CODES: Mutex<Option<HashMap<(String, String), u64>>> = Mutex::new(None);

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The IP of a peer string: "1.2.3.4:5678", "[::1]:5678" or a bare IP. IPv4-mapped IPv6 becomes plain IPv4.
pub fn peer_ip(peer: &str) -> Option<IpAddr> {
    let p = peer.trim();
    let ip = p.parse::<SocketAddr>().map(|a| a.ip()).or_else(|_| p.parse::<IpAddr>()).ok()?;
    Some(ip.to_canonical())
}

/// One connection's key: canonical "ip:port" (or the bare IP when the pool only knows that).
fn peer_key(peer: &str) -> Option<String> {
    let p = peer.trim();
    if let Ok(a) = p.parse::<SocketAddr>() {
        return Some(SocketAddr::new(a.ip().to_canonical(), a.port()).to_string());
    }
    p.parse::<IpAddr>().ok().map(|ip| ip.to_canonical().to_string())
}

/// The Telegram code in a miner's password: a "tg=" + 6 digits part, e.g. "tg=123456" or "x,tg=123456;d=5000".
pub fn tg_code(password: &str) -> Option<String> {
    password
        .split(|c: char| c == ',' || c == ';' || c == '&' || c == '|' || c.is_whitespace())
        .filter_map(|part| {
            let head = part.get(..3)?;
            let digits = part.get(3..)?;
            (head.eq_ignore_ascii_case("tg=") && digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_digit()))
                .then(|| digits.to_string())
        })
        .next()
}

/// A login/authorize of `address` with `password` on the connection `peer`. Remembers the Telegram code until that
/// connection's first accepted share on the address; a login without a code clears an older one of that connection.
pub fn login(address: &str, peer: &str, password: &str) {
    let Some(key) = peer_key(peer) else { return };
    if address.is_empty() {
        return;
    }
    let t = now();
    let mut p = PENDING.lock().unwrap();
    let m = p.get_or_insert_with(HashMap::new);
    let k = (key, address.to_string());
    match tg_code(password) {
        Some(code) => {
            if m.len() >= MAX_CODES && !m.contains_key(&k) {
                m.retain(|_, (_, at)| *at + PENDING_SECS >= t);
                if m.len() >= MAX_CODES {
                    return;
                }
            }
            m.insert(k, (code, t));
        }
        None => {
            m.remove(&k);
        }
    }
}

/// An accepted share from `address` over a connection from `peer` ("ip:port" or bare IP).
pub fn seen(address: &str, peer: &str) {
    let Some(ip) = peer_ip(peer) else { return };
    if address.is_empty() {
        return;
    }
    let t = now();
    {
        let mut b = BOOK.lock().unwrap();
        let m = b.get_or_insert_with(HashMap::new);
        if m.len() < MAX_PAIRS || m.contains_key(&(address.to_string(), ip)) {
            m.insert((address.to_string(), ip), t);
        }
    }
    let Some(key) = peer_key(peer) else { return };
    let code = {
        let mut p = PENDING.lock().unwrap();
        let m = p.get_or_insert_with(HashMap::new);
        match m.remove(&(key, address.to_string())) {
            Some((code, at)) if at + PENDING_SECS >= t => Some(code),
            _ => None,
        }
    };
    if let Some(code) = code {
        let mut c = CODES.lock().unwrap();
        let m = c.get_or_insert_with(HashMap::new);
        if m.len() < MAX_CODES {
            m.insert((address.to_string(), code), t);
        }
    }
}

/// live-ips.json's body: "sessions" = pairs seen in the last WINDOW_SECS, "day" = in the last DAY_SECS (older ones are
/// dropped from memory too).
pub fn snapshot_at(t: u64) -> Value {
    let mut b = BOOK.lock().unwrap();
    let m = b.get_or_insert_with(HashMap::new);
    m.retain(|_, last| *last + DAY_SECS >= t);
    let mut rows: Vec<(&String, &IpAddr, u64)> = m.iter().map(|((a, ip), last)| (a, ip, *last)).collect();
    rows.sort();
    let sessions: Vec<Value> = rows
        .iter()
        .filter(|r| r.2 + WINDOW_SECS >= t)
        .map(|(a, ip, _)| json!({"addr": a, "ip": ip.to_string()}))
        .collect();
    let day: Vec<Value> = rows.iter().map(|(a, ip, last)| json!({"addr": a, "ip": ip.to_string(), "last": last})).collect();
    json!({"updated": t, "sessions": sessions, "day": day})
}

/// tg-codes.json's body: codes confirmed in the last CODE_SECS (older ones and stale pending codes are dropped).
pub fn codes_at(t: u64) -> Value {
    {
        let mut p = PENDING.lock().unwrap();
        p.get_or_insert_with(HashMap::new).retain(|_, (_, at)| *at + PENDING_SECS >= t);
    }
    let mut c = CODES.lock().unwrap();
    let m = c.get_or_insert_with(HashMap::new);
    m.retain(|_, at| *at + CODE_SECS >= t);
    let mut rows: Vec<(&String, &String, u64)> = m.iter().map(|((a, code), at)| (a, code, *at)).collect();
    rows.sort();
    let codes: Vec<Value> = rows.into_iter().map(|(a, code, at)| json!({"addr": a, "code": code, "ts": at})).collect();
    json!({"updated": t, "codes": codes})
}

fn write_file(dir: &Path, name: &str, body: String, mode: u32) {
    let tmp = dir.join(format!("{name}.tmp"));
    if std::fs::write(&tmp, body).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode));
        }
        let _ = std::fs::rename(&tmp, dir.join(name));
    }
}

fn write(dir: &Path) {
    let t = now();
    // 0644: the site runs as another user than this pool, and pool.log next to it already holds the same IPs
    write_file(dir, "live-ips.json", snapshot_at(t).to_string(), 0o644);
    write_file(dir, "tg-codes.json", codes_at(t).to_string(), 0o600);
}

/// Starts the writer thread (call once, with the pool's data dir).
pub fn start(dir: PathBuf) {
    std::thread::spawn(move || loop {
        write(&dir);
        std::thread::sleep(WRITE_EVERY);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn liveips_peer_forms() {
        assert_eq!(peer_ip("1.2.3.4:5678").unwrap().to_string(), "1.2.3.4");
        assert_eq!(peer_ip("[::ffff:1.2.3.4]:5678").unwrap().to_string(), "1.2.3.4");
        assert_eq!(peer_ip("[2a01:e5c0::2]:1").unwrap().to_string(), "2a01:e5c0::2");
        assert_eq!(peer_ip("5.6.7.8").unwrap().to_string(), "5.6.7.8");
        assert!(peer_ip("?").is_none());
        assert!(peer_ip("").is_none());
        assert_eq!(peer_key("[::ffff:1.2.3.4]:5678").unwrap(), "1.2.3.4:5678");
    }

    #[test]
    fn liveips_window_and_shape() {
        seen("liveips-test-addr", "9.9.9.9:1");
        seen("liveips-test-addr", "9.9.9.9:2");
        seen("", "9.9.9.8:1");
        seen("liveips-test-addr", "nonsense");
        let t = now();
        let v = snapshot_at(t);
        assert_eq!(v["updated"].as_u64(), Some(t));
        let mine: Vec<&Value> =
            v["sessions"].as_array().unwrap().iter().filter(|s| s["addr"] == "liveips-test-addr").collect();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0]["ip"], "9.9.9.9");
        let later = snapshot_at(t + WINDOW_SECS + 1);
        assert!(!later["sessions"].as_array().unwrap().iter().any(|s| s["addr"] == "liveips-test-addr"));
        let day: Vec<&Value> =
            later["day"].as_array().unwrap().iter().filter(|s| s["addr"] == "liveips-test-addr").collect();
        assert_eq!(day.len(), 1);
        assert_eq!(day[0]["ip"], "9.9.9.9");
        assert!(day[0]["last"].as_u64().unwrap() >= t);
        let gone = snapshot_at(t + DAY_SECS + 1);
        assert!(!gone["day"].as_array().unwrap().iter().any(|s| s["addr"] == "liveips-test-addr"));
    }

    #[test]
    fn liveips_tg_code_parse() {
        assert_eq!(tg_code("tg=123456").as_deref(), Some("123456"));
        assert_eq!(tg_code("x,tg=123456").as_deref(), Some("123456"));
        assert_eq!(tg_code("d=5000;TG=654321").as_deref(), Some("654321"));
        assert_eq!(tg_code("x tg=000001 y").as_deref(), Some("000001"));
        assert_eq!(tg_code("x"), None);
        assert_eq!(tg_code(""), None);
        assert_eq!(tg_code("tg=12345"), None);
        assert_eq!(tg_code("tg=1234567"), None);
        assert_eq!(tg_code("tg=12345a"), None);
        assert_eq!(tg_code("xtg=123456"), None);
        assert_eq!(tg_code("tg=１２３４５６"), None);
    }

    #[test]
    fn liveips_tg_code_needs_share_on_same_connection() {
        let a = "liveips-tg-addr";
        // code on one connection, share on another: nothing
        login(a, "7.7.7.7:100", "x,tg=111111");
        seen(a, "7.7.7.7:101");
        // code then share on the same connection: listed
        login(a, "7.7.7.7:200", "tg=222222");
        seen(a, "[::ffff:7.7.7.7]:200");
        // a later login without a code clears the waiting one
        login(a, "7.7.7.7:300", "tg=333333");
        login(a, "7.7.7.7:300", "x");
        seen(a, "7.7.7.7:300");
        // share for another address on that connection does not confirm it
        login(a, "7.7.7.7:400", "tg=444444");
        seen("liveips-tg-other", "7.7.7.7:400");
        let t = now();
        let v = codes_at(t);
        let mine: Vec<&str> = v["codes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["addr"] == a)
            .map(|c| c["code"].as_str().unwrap())
            .collect();
        assert_eq!(mine, vec!["222222"]);
        let later = codes_at(t + CODE_SECS + 1);
        assert!(!later["codes"].as_array().unwrap().iter().any(|c| c["addr"] == a));
    }
}
