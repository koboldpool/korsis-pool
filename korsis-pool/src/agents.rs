//! Which miner software each address.worker uses, so the wallet page can tell people to update (prep 2026-12-11).
//! `note()` at login (and optionally on accepted shares), `seen()` on accepted shares. A background thread started
//! by `start()` writes <pool-data>/agents.json at most once a minute (tmp + rename); entries not seen for 7 days are
//! dropped. Shape (the site reads it):
//! {"updated": <unix ts>, "agents": {"<address>": {"<worker>": {"agent": "<max 100 chars>", "last_seen": <unix ts>}}}}
//! Only needs std and serde_json. Never pass a password here.

use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const KEEP_SECS: u64 = 7 * 24 * 3600;
const MAX_AGENT: usize = 100;
const WRITE_EVERY: Duration = Duration::from_secs(60);

struct Entry {
    agent: String,
    last_seen: u64,
}

struct Book {
    map: BTreeMap<String, BTreeMap<String, Entry>>,
    dirty: bool,
}

static BOOK: Mutex<Book> = Mutex::new(Book { map: BTreeMap::new(), dirty: false });

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The agent string as stored: control characters dropped, trimmed, at most 100 characters.
pub fn clean(agent: &str) -> String {
    let s: String = agent.chars().filter(|c| !c.is_control()).collect();
    s.trim().chars().take(MAX_AGENT).collect()
}

fn worker_key(worker: &str) -> String {
    let w = worker.trim();
    if w.is_empty() { "default".to_string() } else { w.to_string() }
}

/// Records (or refreshes) the agent of address.worker. Call after a successful login/authorize.
pub fn note(address: &str, worker: &str, agent: &str) {
    if address.is_empty() {
        return;
    }
    let mut b = BOOK.lock().unwrap();
    b.map.entry(address.to_string()).or_default().insert(worker_key(worker), Entry { agent: clean(agent), last_seen: now() });
    b.dirty = true;
}

/// Refreshes last_seen of a known address.worker (e.g. on an accepted share). Unknown pairs are ignored.
pub fn seen(address: &str, worker: &str) {
    let mut b = BOOK.lock().unwrap();
    let t = now();
    let hit = match b.map.get_mut(address).and_then(|m| m.get_mut(&worker_key(worker))) {
        Some(e) if e.last_seen != t => {
            e.last_seen = t;
            true
        }
        _ => false,
    };
    if hit {
        b.dirty = true;
    }
}

/// Loads <dir>/agents.json (so a restart keeps the last 7 days) and starts the writer thread.
pub fn start(dir: PathBuf) {
    load(&dir.join("agents.json"));
    std::thread::spawn(move || {
        let mut last: Option<Instant> = None;
        loop {
            std::thread::sleep(Duration::from_secs(5));
            if last.is_some_and(|l| l.elapsed() < WRITE_EVERY) {
                continue;
            }
            if let Some(body) = snapshot() {
                let tmp = dir.join("agents.json.tmp");
                if std::fs::write(&tmp, body).is_ok() {
                    let _ = std::fs::rename(&tmp, dir.join("agents.json"));
                }
                last = Some(Instant::now());
            }
        }
    });
}

fn load(path: &Path) {
    let Some(v) = std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) else { return };
    let Some(agents) = v.get("agents").and_then(|a| a.as_object()) else { return };
    let mut b = BOOK.lock().unwrap();
    for (addr, workers) in agents {
        let Some(workers) = workers.as_object() else { continue };
        for (w, e) in workers {
            let agent = e.get("agent").and_then(|a| a.as_str()).unwrap_or("");
            let last_seen = e.get("last_seen").and_then(|t| t.as_u64()).unwrap_or(0);
            b.map.entry(addr.clone()).or_default().insert(w.clone(), Entry { agent: clean(agent), last_seen });
        }
    }
}

/// Drops entries older than 7 days; returns the file body when something changed since the last write.
fn snapshot() -> Option<Vec<u8>> {
    let mut b = BOOK.lock().unwrap();
    let t = now();
    let cut = t.saturating_sub(KEEP_SECS);
    let before: usize = b.map.values().map(|m| m.len()).sum();
    for m in b.map.values_mut() {
        m.retain(|_, e| e.last_seen >= cut);
    }
    b.map.retain(|_, m| !m.is_empty());
    let after: usize = b.map.values().map(|m| m.len()).sum();
    if !b.dirty && before == after {
        return None;
    }
    b.dirty = false;
    let mut agents = Map::new();
    for (addr, m) in &b.map {
        let mut ws = Map::new();
        for (w, e) in m {
            ws.insert(w.clone(), json!({"agent": e.agent, "last_seen": e.last_seen}));
        }
        agents.insert(addr.clone(), Value::Object(ws));
    }
    serde_json::to_vec(&json!({"updated": t, "agents": agents})).ok()
}
