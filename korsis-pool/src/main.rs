// Kobold Pool engine for Korsis (KRSS).
//
// v0.2.9 (22 Dec 2026, security): a share counts once (it could be sent again until the next block); lines over 16 KB,
// no login within 60 s, an hour of silence or a write stuck for 5 s close the connection; connection caps (limits.rs).
// v0.2.8 (19 Dec 2026): login address case-insensitive ("Krss1_.." was refused), always stored as the
// canonical lowercase address; plus the staged 17 Dec live-ips.json + Telegram code (tglink) changes.
// v0.2.7 (16 Dec 2026): the PPLNS window survives restarts. At start it is rebuilt
// from the end of shares.jsonl (read backwards in 1 MiB chunks, the last --pplns-window "pplns" lines, weight = diff;
// solo, torn and unreadable lines skipped). A torn last line gets a "\n" so the next share starts a fresh line. The
// share line is written while the window lock is held, so file order == window order.
// v0.2.6 (16 Dec 2026): mining.authorize accepts "address.worker" (or "address+worker") in params[0] (a korsis-miner
// 0.1.1 at 96.9.211.56 was refused with it); the right part is the worker when params[1] is empty, "x" or missing.
// v0.2.5 (16 Dec 2026): stratum extensions answered so no miner is turned away over them:
// mining.hashgate gets Suprnova's own "Not supported";
// mining.configure each extension false; suggest_difficulty/suggest_target/extranonce.subscribe/multi_version/hashrate/
// eth_submitHashrate true; mining.ping/ping "pong"; keepalived {"status":"KEEPALIVED"}. Not logged. "login" (XMRig)
// and other methods unchanged.
// v0.2.4 (13 Dec 2026): "kobold.ping" (our monitor) answered like our other pools ("unknown method"), not logged.
// v0.2.3 (13 Dec 2026): "login" (XMRig) and other unknown methods get an error naming korsis-miner.
// v0.2.2 (13 Dec 2026): stats.json / pool-config.json for the site + kobold_watch, site fields in shares.jsonl
// (worker, work) and blocks.jsonl (event found + result, id, finder, effort).
// v0.2.1 (13 Dec 2026, mainnet prep): agents.json + pool.log session lines (kick_watch format),
// unknown methods answered, share targets may be easier than pow_limit (floor 2^248, ~256 hashes)
// so vardiff works at real difficulty, and PPLNS credit is weighted by share difficulty.
//
// v0.2.0 (11 Dec 2026): talks to the node's OFFICIAL upstream REST mining interface
// (korsis-rpc, main 4182b3e, docs/POOL_MINING_API.md). No node patch needed any more.
//   * work:   GET  /api/v1/block-template/:miner_addr
//             (header + header_bincode_hex + timestamp_offset / nonce_offset + pow_params.salt_hex)
//   * submit: POST /api/v1/submit-block  {header, pow_hash, transactions}
//             200 accepted / 400 invalid_* / 409 stale / 503 busy
//   * tip:    GET  /api/v1/mining-info  (block_height + tip_hash), polled; any tip_hash change
//             (new block OR reorg) => fresh templates + clean jobs; shares on the old tip = stale.
//
// Share check: patch the nonce (and the job timestamp) into the node's pre-serialized header bytes at
// the given offsets and hash KorsisHash-v1 directly: SHA3-256(Argon2id(buf, salt) || nonce_le).
//
// Stratum-like line-JSON server on two ports (PPLNS 3980 + SOLO 3990), 0% fee, per-connection
// vardiff. PPLNS jobs credit the pool address (one shared job); SOLO jobs credit the miner's own
// address (coinbase straight to them). PPLNS credit = reward_quanta + fees_quanta (0% fee).
// Shares -> shares.jsonl; accepted blocks + PPLNS split -> blocks.jsonl (payout.py consumes it).

use anyhow::{anyhow, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use clap::Parser;
use korsis_pow::{hash_meets_target, pow_limit};
use korsis_protocol::{BlockHeader, BASE_UNIT_QUANTA};
use sha3::{Digest, Sha3_256};
use std::collections::{HashMap, VecDeque};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex};

mod agents;
mod liveips;
mod dedupe;
mod limits;

/// Answer to "login" (XMRig) and every other method this pool does not speak.
const UNSUPPORTED_MSG: &str = "XMRig is not supported for Korsis. Use korsis-miner: https://koboldpool.com/korsis/";
mod u256;

/// 16 Dec 2026: the answer to a stratum extension a miner may send besides subscribe/authorize/submit, or None for
/// methods of other protocols (XMRig's login, eth_submitLogin, ...), which keep the "use korsis-miner" error.
fn extension_reply(method: &str, id: &serde_json::Value, params: &serde_json::Value) -> Option<serde_json::Value> {
    use serde_json::json;
    let ok = |r: serde_json::Value| json!({"id": id, "result": r, "error": null});
    Some(match method {
        // suprminer's probe for HashGate (HCP), Suprnova's marketplace control protocol: Suprnova's own pools' answer.
        "mining.hashgate" => json!({"id": id, "result": null, "error": [20, "Not supported", null]}),
        // BIP310: every extension asked for is answered "not used".
        "mining.configure" => {
            let asked = params.get(0).and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let no: serde_json::Map<String, serde_json::Value> =
                asked.iter().filter_map(|e| e.as_str()).map(|e| (e.to_string(), json!(false))).collect();
            ok(serde_json::Value::Object(no))
        }
        // Vardiff sets the difficulty; suggestions and hashrate reports are accepted and ignored.
        "mining.suggest_difficulty" | "mining.suggest_target" | "mining.extranonce.subscribe" | "mining.multi_version"
        | "mining.hashrate" | "eth_submitHashrate" => ok(json!(true)),
        "mining.ping" | "ping" => ok(json!("pong")),
        "keepalived" => ok(json!({"status": "KEEPALIVED"})),
        _ => return None,
    })
}

#[derive(Parser, Clone)]
#[command(name = "korsis-pool", about = "Kobold Pool engine for Korsis (KRSS). TEST ONLY.")]
struct Args {
    /// Node RPC base URL (official REST mining interface). Keep the node RPC on 127.0.0.1.
    #[arg(long, default_value = "http://127.0.0.1:8547")]
    node_rpc: String,
    /// Pool wallet address (krss1_...): receives PPLNS coinbase.
    #[arg(long)]
    pool_address: String,
    #[arg(long, default_value = "0.0.0.0")]
    bind: String,
    #[arg(long, default_value_t = 3980)]
    pplns_port: u16,
    #[arg(long, default_value_t = 3990)]
    solo_port: u16,
    #[arg(long, default_value = "./pool-data")]
    data_dir: PathBuf,
    /// Devnet (pow_limit for the vardiff clamp). Hash params come from the node's template.
    #[arg(long)]
    devnet: bool,
    /// PPLNS window length in shares.
    #[arg(long, default_value_t = 100)]
    pplns_window: usize,
    /// Tip poll interval in ms (GET /api/v1/mining-info; tip_hash change => new work).
    #[arg(long, default_value_t = 1000)]
    poll_ms: u64,
    /// Re-fetch the template even without a new tip (new mempool txs, fresh timestamp), seconds.
    #[arg(long, default_value_t = 30)]
    job_refresh_secs: u64,
    /// Initial vardiff shift: share_target = min(block_target << shift, pow_limit). 0 = shares==blocks.
    #[arg(long, default_value_t = 0)]
    start_shift: u32,
    /// Enable per-connection vardiff retargeting (no-op on devnet; block target == pow_limit there).
    #[arg(long)]
    vardiff: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Pplns,
    Solo,
}
impl Mode {
    fn as_str(&self) -> &'static str {
        match self {
            Mode::Pplns => "pplns",
            Mode::Solo => "solo",
        }
    }
}

/// One block template from GET /api/v1/block-template/:miner_addr.
struct Template {
    header: BlockHeader,
    bytes: Vec<u8>,
    ts_off: usize,
    nonce_off: usize,
    salt: Vec<u8>,
    target: [u8; 32],
    memory_kib: u32,
    iterations: u32,
    transactions: serde_json::Value, // passed back to submit-block unchanged
    min_ts_excl: u64,
    max_ts_incl: u64,
    reward_quanta: u64,
    fees_quanta: u64,
}

/// A job = template + the timestamp we chose for it (patched into header + bytes).
#[derive(Clone)]
struct JobEntry {
    id: String,
    mode: Mode,
    tpl: Arc<Template>,
    header: BlockHeader,
    bytes: Vec<u8>,
    prev_hex: String,
}

#[derive(Default)]
struct Stats {
    shares: u64,
    stale: u64,
    rejected: u64,
    blocks: u64,
    block_stale: u64,
    reorgs: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
struct Tip {
    height: u64,
    hash: String,
}

struct Pool {
    rpc: String,
    pool_address: String,
    limit: [u8; 32],
    pplns_window: usize,
    data_dir: PathBuf,
    vardiff: bool,
    start_shift: u32,
    job_refresh_secs: u64,
    job_counter: AtomicU64,
    jobs: Mutex<HashMap<String, JobEntry>>,
    pplns_shares: Mutex<VecDeque<(String, u64)>>,
    /// Work already submitted, by parent block (see dedupe.rs, work_key).
    seen: Mutex<dedupe::Seen<[u8; 32], [u8; 32]>>,
    sessions: AtomicU64,
    live: AtomicU64,
    started: u64,
    node_ok: std::sync::atomic::AtomicBool,
    peers: AtomicU64,
    round_work: Mutex<f64>,
    // accepted shares of the last 10 min: (ts, addr, worker, solo, work) -> stats.json hash rates
    recent: Mutex<VecDeque<(u64, String, String, bool, f64)>>,
    files: Mutex<Files>,
    stats: Mutex<Stats>,
    tip: watch::Sender<Tip>,
    pplns_job: watch::Sender<Option<Arc<JobEntry>>>,
}

#[derive(Default)]
struct Files {
    shares: Option<std::fs::File>,
    blocks: Option<std::fs::File>,
}

/// Share difficulty in expected hashes (2^256 / target), at least 1. PPLNS weight.
fn target_weight(t: &[u8; 32]) -> u64 {
    let v = t.iter().fold(0f64, |a, b| a * 256.0 + *b as f64);
    if v <= 0.0 { return u64::MAX; }
    ((2f64.powi(256) / v).round() as u64).max(1)
}

/// Easiest share target we hand out: the network pow_limit or 2^248 (~256 hashes), whichever is easier.
fn share_limit(devnet: bool) -> [u8; 32] {
    let mut floor = [0xFFu8; 32];
    floor[0] = 0x00;
    let pl = pow_limit(devnet);
    if pl > floor { pl } else { floor }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

// --- node RPC (blocking ureq, called from spawn_blocking) ---

/// GET returning (status, json). 4xx/5xx bodies are JSON too.
fn http_get(url: &str) -> Result<(u16, serde_json::Value)> {
    match ureq::get(url).timeout(Duration::from_secs(10)).call() {
        Ok(r) => Ok((r.status(), r.into_json()?)),
        Err(ureq::Error::Status(code, r)) => Ok((code, r.into_json().unwrap_or(serde_json::Value::Null))),
        Err(e) => Err(anyhow!("GET {url}: {e}")),
    }
}

fn node_tip(rpc: &str) -> Result<(Tip, u64)> {
    let (code, v) = http_get(&format!("{rpc}/api/v1/mining-info"))?;
    if code != 200 {
        return Err(anyhow!("mining-info HTTP {code}"));
    }
    let peers = v["connected_peers"].as_u64().unwrap_or(0);
    Ok((Tip {
        height: v["block_height"].as_u64().ok_or_else(|| anyhow!("mining-info: no block_height"))?,
        hash: v["tip_hash"].as_str().ok_or_else(|| anyhow!("mining-info: no tip_hash"))?.to_string(),
    }, peers))
}

fn hex32(v: &serde_json::Value) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(v.as_str()?, &mut out).ok()?;
    Some(out)
}

fn node_template(rpc: &str, miner: &str) -> Result<Template> {
    let (code, v) = http_get(&format!("{rpc}/api/v1/block-template/{miner}"))?;
    if code != 200 {
        return Err(anyhow!("block-template HTTP {code}: {}", v.get("error").cloned().unwrap_or_default()));
    }
    let header: BlockHeader = serde_json::from_value(v["header"].clone()).context("template header")?;
    let bytes = hex::decode(v["header_bincode_hex"].as_str().unwrap_or("")).context("header_bincode_hex")?;
    let ts_off = v["timestamp_offset"].as_u64().ok_or_else(|| anyhow!("no timestamp_offset"))? as usize;
    let nonce_off = v["nonce_offset"].as_u64().ok_or_else(|| anyhow!("no nonce_offset"))? as usize;
    if ts_off + 8 > bytes.len() || nonce_off + 8 > bytes.len() {
        return Err(anyhow!("template offsets out of range"));
    }
    let pp = &v["pow_params"];
    let salt = hex::decode(pp["salt_hex"].as_str().unwrap_or("")).context("salt_hex")?;
    let target = hex32(&pp["target_hex"]).ok_or_else(|| anyhow!("bad target_hex"))?;
    Ok(Template {
        header,
        bytes,
        ts_off,
        nonce_off,
        salt,
        target,
        memory_kib: pp["memory_kib"].as_u64().unwrap_or(16_384) as u32,
        iterations: pp["iterations"].as_u64().unwrap_or(1) as u32,
        transactions: v["transactions"].clone(),
        min_ts_excl: v["min_timestamp_exclusive"].as_u64().unwrap_or(0),
        max_ts_incl: v["max_timestamp_inclusive"].as_u64().unwrap_or(u64::MAX),
        reward_quanta: v["reward_quanta"].as_u64().unwrap_or(0),
        fees_quanta: v["fees_quanta"].as_u64().unwrap_or(0),
    })
}

/// POST /api/v1/submit-block. Returns (http_status, json body).
fn node_submit_block(rpc: &str, body: &serde_json::Value) -> Result<(u16, serde_json::Value)> {
    match ureq::post(&format!("{rpc}/api/v1/submit-block"))
        .timeout(Duration::from_secs(30))
        .send_json(body)
    {
        Ok(r) => Ok((r.status(), r.into_json()?)),
        Err(ureq::Error::Status(code, r)) => Ok((code, r.into_json().unwrap_or(serde_json::Value::Null))),
        Err(e) => Err(anyhow!("submit-block: {e}")),
    }
}

/// KorsisHash-v1 straight from the node's pre-serialized header bytes:
/// patch nonce (u64 LE) at nonce_off, Argon2id(buf, salt), then SHA3-256(kdf || nonce_le).
fn pow_hash_patched(job: &JobEntry, nonce: u64) -> Option<[u8; 32]> {
    let t = &job.tpl;
    let mut buf = job.bytes.clone();
    buf[t.nonce_off..t.nonce_off + 8].copy_from_slice(&nonce.to_le_bytes());
    let params = Params::new(t.memory_kib, t.iterations, 1, Some(32)).ok()?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kdf = [0u8; 32];
    a2.hash_password_into(&buf, &t.salt, &mut kdf).ok()?;
    let mut h = Sha3_256::new();
    h.update(kdf);
    h.update(nonce.to_le_bytes());
    Some(h.finalize().into())
}

/// One piece of work = exactly what gets hashed. The same work counts once, whatever job id it is sent under.
fn work_key(job: &JobEntry, nonce: u64) -> [u8; 32] {
    let off = job.tpl.nonce_off;
    let mut h = Sha3_256::new();
    h.update(&job.tpl.salt);
    h.update(&job.bytes[..off]);
    h.update(nonce.to_le_bytes());
    h.update(&job.bytes[off + 8..]);
    h.finalize().into()
}

impl Pool {
    async fn build_job(self: &Arc<Self>, miner: &str, mode: Mode) -> Result<JobEntry> {
        let rpc = self.rpc.clone();
        let miner_s = miner.to_string();
        let tpl = tokio::task::spawn_blocking(move || node_template(&rpc, &miner_s)).await??;
        // Job timestamp: now, kept inside (min_ts_excl, max_ts_incl], patched at timestamp_offset.
        let ts = now_unix().max(tpl.min_ts_excl.saturating_add(1)).min(tpl.max_ts_incl);
        let mut header = tpl.header.clone();
        header.timestamp = ts;
        let mut bytes = tpl.bytes.clone();
        bytes[tpl.ts_off..tpl.ts_off + 8].copy_from_slice(&ts.to_le_bytes());
        let n = self.job_counter.fetch_add(1, Ordering::Relaxed);
        let id = format!("{:x}-{}-{}", header.height, mode.as_str(), n);
        let entry = JobEntry {
            id,
            mode,
            prev_hex: hex::encode(header.prev_hash),
            header,
            bytes,
            tpl: Arc::new(tpl),
        };
        let mut jobs = self.jobs.lock().await;
        jobs.insert(entry.id.clone(), entry.clone());
        if jobs.len() > 512 {
            let cutoff = entry.header.height.saturating_sub(3);
            jobs.retain(|_, j| j.header.height >= cutoff);
        }
        Ok(entry)
    }

    fn share_target(&self, block_target: &[u8; 32], shift: u32) -> [u8; 32] {
        u256::shl_clamp(block_target, shift, &self.limit)
    }

    fn is_stale(&self, entry: &JobEntry) -> bool {
        self.tip.borrow().hash != entry.prev_hex
    }

    async fn append_jsonl(&self, name: &str, val: &serde_json::Value) {
        let mut g = self.files.lock().await;
        let slot = match name {
            "shares.jsonl" => &mut g.shares,
            _ => &mut g.blocks,
        };
        if slot.is_none() {
            *slot = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.data_dir.join(name))
                .ok();
        }
        if let Some(f) = slot.as_mut() {
            let _ = writeln!(f, "{val}");
        }
    }

    /// Submit a solved block. Retries on 503 busy while the job is still on the current tip.
    async fn submit(self: &Arc<Self>, entry: &JobEntry, nonce: u64, pow_hash: [u8; 32]) -> (u16, serde_json::Value) {
        let mut header = entry.header.clone();
        header.nonce = nonce;
        let body = serde_json::json!({
            "header": header,
            "pow_hash": pow_hash.to_vec(),
            "transactions": entry.tpl.transactions,
        });
        for attempt in 0..6 {
            let rpc = self.rpc.clone();
            let b = body.clone();
            let res = tokio::task::spawn_blocking(move || node_submit_block(&rpc, &b)).await;
            let (code, v) = match res {
                Ok(Ok(x)) => x,
                Ok(Err(e)) => (0, serde_json::json!({"accepted": false, "code": "transport", "error": e.to_string()})),
                Err(e) => (0, serde_json::json!({"accepted": false, "code": "join", "error": e.to_string()})),
            };
            if code == 503 && attempt < 5 && !self.is_stale(entry) {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
            return (code, v);
        }
        unreachable!()
    }

    /// Record a valid share, and if it is a full block submit + credit it. Returns a status string.
    async fn on_valid_share(self: &Arc<Self>, addr: &str, worker: &str, entry: &JobEntry, nonce: u64, pow_hash: [u8; 32], is_block: bool, weight: u64) -> String {
        self.stats.lock().await.shares += 1;
        let w = if worker.is_empty() { "default" } else { worker };
        *self.round_work.lock().await += weight as f64;
        self.recent.lock().await.push_back((now_unix(), addr.to_string(), w.to_string(), entry.mode == Mode::Solo, weight as f64));
        let line = share_line(now_unix(), addr, entry.mode, entry.header.height, is_block, weight, w);
        if entry.mode == Mode::Pplns {
            // v0.2.7: line written under the window lock, so the file has the window's order (restart rebuild).
            let mut win = self.pplns_shares.lock().await;
            self.append_jsonl("shares.jsonl", &line).await;
            push_window(&mut win, addr, weight, self.pplns_window);
        } else {
            self.append_jsonl("shares.jsonl", &line).await;
        }

        if !is_block {
            return "share".into();
        }

        let (code, resp) = self.submit(entry, nonce, pow_hash).await;
        if resp.get("accepted").and_then(|a| a.as_bool()) != Some(true) {
            let c = resp.get("code").and_then(|c| c.as_str()).unwrap_or("?").to_string();
            if code == 409 {
                // lost the race (someone else's block, or a duplicate of ours): share still counts.
                self.stats.lock().await.block_stale += 1;
            } else {
                tracing::warn!("block #{} rejected by node: HTTP {code} {c} {}", entry.header.height,
                    resp.get("error").cloned().unwrap_or_default());
            }
            return format!("block not accepted: {c}");
        }

        let height = entry.header.height;
        let hash_hex = hex::encode(pow_hash);
        // We know the new tip right away: publish it so jobs on the old tip go stale immediately.
        self.tip.send_replace(Tip { height, hash: hash_hex.clone() });
        let reward = entry.tpl.reward_quanta + entry.tpl.fees_quanta; // 0% fee: all of it
        let effort = {
            let mut rw = self.round_work.lock().await;
            let e = *rw / target_weight(&entry.tpl.target) as f64;
            *rw = 0.0;
            e
        };
        let finder = format!("{addr}.{w}");
        self.stats.lock().await.blocks += 1;
        match entry.mode {
            Mode::Pplns => {
                let credits = self.pplns_split(reward).await;
                self.append_jsonl("blocks.jsonl", &serde_json::json!({
                    "ts": now_unix(), "height": height, "hash": hash_hex, "prev_hash": entry.prev_hex,
                    "mode": "pplns", "finder": addr, "reward_quanta": entry.tpl.reward_quanta,
                    "fees_quanta": entry.tpl.fees_quanta, "credits": credits,
                    "event": "found", "id": hash_hex, "finder": finder, "fee_bp": 0, "effort": effort, "reward": reward,
                })).await;
                tracing::info!("PPLNS BLOCK #{height} ({}..) {} KRSS split {} ways",
                    &hash_hex[..12], reward as f64 / BASE_UNIT_QUANTA as f64, credits.len());
            }
            Mode::Solo => {
                self.append_jsonl("blocks.jsonl", &serde_json::json!({
                    "ts": now_unix(), "height": height, "hash": hash_hex, "prev_hash": entry.prev_hex,
                    "mode": "solo", "finder": addr, "reward_quanta": entry.tpl.reward_quanta,
                    "fees_quanta": entry.tpl.fees_quanta, "paid_via": "coinbase-direct",
                    "event": "found", "id": hash_hex, "finder": finder, "fee_bp": 0, "effort": effort, "reward": reward,
                })).await;
                tracing::info!("SOLO BLOCK #{height} ({}..) {} KRSS -> {addr} (coinbase direct)",
                    &hash_hex[..12], reward as f64 / BASE_UNIT_QUANTA as f64);
            }
        }
        self.append_jsonl("blocks.jsonl", &serde_json::json!({
            "event": "result", "id": hash_hex, "accepted": true, "code": "ok", "height": height, "ts": now_unix(),
        })).await;
        "block".into()
    }

    /// Split `reward` quanta across the addresses in the current PPLNS window, proportional to share difficulty.
    async fn pplns_split(&self, reward: u64) -> HashMap<String, u64> {
        split_window(&*self.pplns_shares.lock().await, reward)
    }
}

/// One shares.jsonl record (same fields as 0.2.2-0.2.6).
fn share_line(ts: u64, addr: &str, mode: Mode, height: u64, is_block: bool, weight: u64, worker: &str) -> serde_json::Value {
    serde_json::json!({
        "ts": ts, "addr": addr, "mode": mode.as_str(),
        "height": height, "block": is_block, "diff": weight,
        "worker": worker, "work": weight as f64,
    })
}

/// Add one PPLNS share to the window, keeping the last `n`.
fn push_window(w: &mut VecDeque<(String, u64)>, addr: &str, weight: u64, n: usize) {
    w.push_back((addr.to_string(), weight));
    while w.len() > n {
        w.pop_front();
    }
}

/// Split `reward` quanta across the window's addresses, proportional to share difficulty.
fn split_window(w: &VecDeque<(String, u64)>, reward: u64) -> HashMap<String, u64> {
    let mut counts: HashMap<String, u64> = HashMap::new();
    for (a, wt) in w.iter() {
        *counts.entry(a.clone()).or_insert(0) += *wt;
    }
    let total: u64 = counts.values().sum();
    let mut out = HashMap::new();
    if total == 0 {
        return out;
    }
    // Largest-remainder so the quanta sum to exactly `reward`.
    let mut assigned = 0u64;
    let mut rema: Vec<(String, u128)> = Vec::new();
    for (a, c) in &counts {
        let exact = (reward as u128) * (*c as u128);
        let q = (exact / total as u128) as u64;
        assigned += q;
        out.insert(a.clone(), q);
        rema.push((a.clone(), exact % total as u128));
    }
    let mut leftover = reward - assigned;
    rema.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    for (a, _) in rema {
        if leftover == 0 {
            break;
        }
        *out.get_mut(&a).unwrap() += 1;
        leftover -= 1;
    }
    out
}

/// v0.2.7: what the start-up read of shares.jsonl found.
#[derive(Default, Debug)]
struct WindowTail {
    window: VecDeque<(String, u64)>,
    /// lines looked at (any mode)
    lines: u64,
    /// unreadable "pplns" lines skipped (not counting a torn last line)
    bad: u64,
    /// the file did not end with "\n": its last line is a cut-off write, skipped
    torn_tail: bool,
}

/// Longest line we keep while reading backwards; anything longer is junk (a share line is ~230 bytes).
const MAX_LINE: usize = 64 * 1024;

/// v0.2.7: rebuild the PPLNS window from the end of shares.jsonl: the last `n` "pplns" lines (oldest first), weight =
/// "diff". Reads backwards in `chunk`-byte pieces, so only the tail is read however big the file is. A missing file
/// = empty window.
fn read_window_tail(path: &std::path::Path, n: usize, chunk: u64) -> std::io::Result<WindowTail> {
    use std::io::{Read, Seek, SeekFrom};
    let mut t = WindowTail::default();
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(t),
        Err(e) => return Err(e),
    };
    let mut rev: Vec<(String, u64)> = Vec::new(); // newest first
    let take = |line: &[u8], t: &mut WindowTail, rev: &mut Vec<(String, u64)>| {
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            return;
        }
        t.lines += 1;
        // cheap pre-filter: solo lines are most of the file
        if !line.windows(7).any(|x| x == b"\"pplns\"") {
            return;
        }
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(line) else {
            t.bad += 1;
            return;
        };
        if v["mode"].as_str() != Some("pplns") {
            return;
        }
        match (v["addr"].as_str(), v["diff"].as_u64()) {
            (Some(a), Some(d)) if !a.is_empty() => rev.push((a.to_string(), d)),
            _ => t.bad += 1,
        }
    };
    let mut pos = f.metadata()?.len();
    let mut carry: Vec<u8> = Vec::new(); // start of the line that continues into the bytes already read
    let mut carry_junk = false; // that line is longer than MAX_LINE
    let mut at_tail = true; // the piece after the file's last "\n" is not a finished line
    let chunk = chunk.max(1);
    while pos > 0 && rev.len() < n {
        let start = pos.saturating_sub(chunk);
        let mut buf = vec![0u8; (pos - start) as usize];
        f.seek(SeekFrom::Start(start))?;
        f.read_exact(&mut buf)?;
        pos = start;
        let (Some(first_nl), Some(last_nl)) =
            (buf.iter().position(|b| *b == b'\n'), buf.iter().rposition(|b| *b == b'\n'))
        else {
            // no line end here: all of it belongs to the line in `carry`
            if carry_junk || carry.len() + buf.len() > MAX_LINE {
                carry.clear();
                carry_junk = true;
            } else {
                buf.extend_from_slice(&carry);
                carry = buf;
            }
            continue;
        };
        let mut last = buf[last_nl + 1..].to_vec();
        last.extend_from_slice(&carry);
        if at_tail {
            t.torn_tail = carry_junk || !last.is_empty();
            at_tail = false;
        } else if !carry_junk {
            take(&last, &mut t, &mut rev); // an over-long junk line is skipped
        }
        carry_junk = false;
        if first_nl < last_nl {
            for line in buf[first_nl + 1..last_nl].rsplit(|b| *b == b'\n') {
                if rev.len() >= n {
                    break;
                }
                take(line, &mut t, &mut rev);
            }
        }
        carry = buf[..first_nl].to_vec();
    }
    // the file's first line (or the whole file when it has no "\n")
    if pos == 0 && rev.len() < n {
        if at_tail {
            t.torn_tail = carry_junk || !carry.is_empty();
        } else if !carry_junk {
            take(&carry, &mut t, &mut rev);
        }
    }
    rev.truncate(n);
    t.window = rev.into_iter().rev().collect();
    Ok(t)
}

/// v0.2.7 start-up: rebuild the window, and end a torn last line so the next share starts a fresh line.
fn restore_window(data_dir: &std::path::Path, n: usize) -> VecDeque<(String, u64)> {
    let path = data_dir.join("shares.jsonl");
    let t0 = std::time::Instant::now();
    match read_window_tail(&path, n, 1 << 20) {
        Ok(t) => {
            if t.torn_tail {
                match std::fs::OpenOptions::new().append(true).open(&path).and_then(|mut f| f.write_all(b"\n")) {
                    Ok(()) => tracing::warn!("shares.jsonl ended in a cut-off line (skipped); added a line end"),
                    Err(e) => tracing::warn!("shares.jsonl ended in a cut-off line (skipped); adding a line end failed: {e}"),
                }
            }
            let addrs: std::collections::HashSet<&str> = t.window.iter().map(|(a, _)| a.as_str()).collect();
            tracing::info!("PPLNS window restored from shares.jsonl: {} of {} shares, {} miners ({} lines read, {} unreadable skipped, {} ms)",
                t.window.len(), n, addrs.len(), t.lines, t.bad, t0.elapsed().as_millis());
            t.window
        }
        Err(e) => {
            tracing::warn!("PPLNS window NOT restored (shares.jsonl: {e}); starting empty");
            VecDeque::new()
        }
    }
}

/// The write side of a connection; `dead` once a write failed or took too long (the session then ends).
struct Out {
    w: tokio::net::tcp::OwnedWriteHalf,
    dead: bool,
}

async fn send_line(w: &mut Out, v: &serde_json::Value) -> Result<()> {
    if w.dead {
        return Err(anyhow!("connection is closed"));
    }
    let mut s = serde_json::to_string(v)?;
    s.push('\n');
    let sent = tokio::time::timeout(limits::WRITE_TIMEOUT, async {
        w.w.write_all(s.as_bytes()).await?;
        w.w.flush().await
    })
    .await;
    if !matches!(sent, Ok(Ok(()))) {
        w.dead = true;
        return Err(anyhow!("write failed"));
    }
    Ok(())
}

const MAX_LINE_IN: usize = 16_384;
const IDLE_S: u64 = 3600;

/// `lines()` with a length cap. Safe to cancel in select!: what was read so far stays in `part`.
async fn next_line<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R, part: &mut Vec<u8>) -> std::io::Result<Option<String>> {
    loop {
        let chunk = r.fill_buf().await?;
        if chunk.is_empty() {
            if part.is_empty() {
                return Ok(None);
            }
            break;
        }
        let (n, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if part.len() + n > MAX_LINE_IN {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "line too long"));
        }
        part.extend_from_slice(&chunk[..n]);
        r.consume(n);
        if done {
            break;
        }
    }
    let line = std::mem::take(part);
    match String::from_utf8(line) {
        Ok(s) => Ok(Some(s.trim_end_matches(['\r', '\n']).to_string())),
        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8")),
    }
}

async fn notify(w: &mut Out, j: &JobEntry) -> Result<()> {
    let header_json = serde_json::to_string(&j.header)?;
    send_line(w, &serde_json::json!({
        "id": null,
        "method": "mining.notify",
        "params": [j.id, header_json, hex::encode(j.tpl.target), true],
    })).await
}

async fn send_job(w: &mut Out, j: &JobEntry, share_target: &[u8; 32]) {
    let _ = send_line(w, &serde_json::json!({"id": null, "method": "mining.set_target", "params": [hex::encode(share_target)]})).await;
    let _ = notify(w, j).await;
}

async fn handle_conn(pool: Arc<Pool>, socket: TcpStream, mode: Mode) {
    socket.set_nodelay(true).ok();
    let peer = socket.peer_addr().map(|a| a.to_string()).unwrap_or_else(|_| "?".into());
    let sid = pool.sessions.fetch_add(1, Ordering::Relaxed) + 1;
    let mut agent = String::new();
    let mut worker = String::new();
    let (rd, wr) = socket.into_split();
    let mut wr = Out { w: wr, dead: false };
    pool.live.fetch_add(1, Ordering::Relaxed);
    let mut rd = BufReader::new(rd);
    let mut part = Vec::new();
    let opened = std::time::Instant::now();
    let mut last_line = opened;
    let mut why = "disconnected";

    let mut payout: Option<String> = None;
    let mut shift = pool.start_shift;
    let mut cur_share_target = [0u8; 32];
    let mut cur_job: Option<Arc<JobEntry>> = None;
    let mut job_made = now_unix();

    // PPLNS connections follow the shared job; solo connections build their own on tip change.
    let mut pplns_rx = pool.pplns_job.subscribe();
    let mut tip_rx = pool.tip.subscribe();
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    let mut vd_window_start = now_unix();
    let mut vd_shares = 0u64;

    loop {
        tokio::select! {
            line = next_line(&mut rd, &mut part) => {
                let line = match line {
                    Ok(Some(l)) => l,
                    Ok(None) => break,
                    Err(e) => {
                        if e.kind() == std::io::ErrorKind::InvalidData { why = "bad line (too long or not text)"; }
                        break;
                    }
                };
                last_line = std::time::Instant::now();
                if line.trim().is_empty() { continue; }
                let v: serde_json::Value = match serde_json::from_str(&line) { Ok(v) => v, Err(_) => continue };
                let id = v.get("id").cloned().unwrap_or(serde_json::Value::Null);
                match v.get("method").and_then(|m| m.as_str()) {
                    Some("mining.subscribe") => {
                        agent = agents::clean(v["params"][0].as_str().unwrap_or(""));
                        let _ = send_line(&mut wr, &serde_json::json!({"id": id, "result": {"ok": true}, "error": null})).await;
                    }
                    Some("mining.authorize") => {
                        let login = v["params"][0].as_str().unwrap_or("").to_string();
                        let pass = v["params"][1].as_str().unwrap_or("");
                        let Some((addr, login_worker)) = split_login(&login, &without_tg_code(pass)) else {
                            let shown: String = login.chars().filter(|c| !c.is_control()).take(80).collect();
                            tracing::info!("session {sid} {peer} refused mining.authorize: invalid krss1_ address login \"{shown}\" agent={agent:?}");
                            let _ = send_line(&mut wr, &serde_json::json!({"id": id, "result": false, "error": "invalid krss1_ address"})).await;
                            break;
                        };
                        worker = login_worker.chars().filter(|c| !c.is_control()).take(64).collect();
                        tracing::info!("session {sid} {peer} authorized {addr}.{worker}{} agent={agent:?}",
                            if mode == Mode::Solo { " (solo)" } else { "" });
                        agents::note(&addr, &worker, &agent);
                        liveips::login(&addr, &peer, pass);
                        payout = Some(addr.clone());
                        let _ = send_line(&mut wr, &serde_json::json!({"id": id, "result": true, "error": null})).await;
                        let first = match mode {
                            Mode::Pplns => pool.pplns_job.borrow().clone().map(Ok)
                                .unwrap_or(Err(anyhow!("no pplns job yet"))),
                            Mode::Solo => pool.build_job(&addr, Mode::Solo).await.map(Arc::new),
                        };
                        match first {
                            Ok(j) => {
                                cur_share_target = pool.share_target(&j.tpl.target, shift);
                                send_job(&mut wr, &j, &cur_share_target).await;
                                cur_job = Some(j);
                                job_made = now_unix();
                            }
                            Err(e) => tracing::warn!("first job: {e}"),
                        }
                    }
                    Some("mining.submit") => {
                        let Some(ref addr) = payout else {
                            let _ = send_line(&mut wr, &serde_json::json!({"id": id, "result": false, "error": "not authorized"})).await;
                            continue;
                        };
                        let job_id = v["params"][1].as_str().unwrap_or("");
                        let nonce: Option<u64> = v["params"][2].as_str().and_then(|s| s.parse().ok());
                        let entry = pool.jobs.lock().await.get(job_id).cloned();
                        let (Some(entry), Some(nonce)) = (entry, nonce) else {
                            pool.stats.lock().await.rejected += 1;
                            let _ = send_line(&mut wr, &serde_json::json!({"id": id, "result": false, "error": "unknown job or bad nonce"})).await;
                            continue;
                        };
                        if pool.is_stale(&entry) {
                            pool.stats.lock().await.stale += 1;
                            let _ = send_line(&mut wr, &serde_json::json!({"id": id, "result": false, "error": "stale job"})).await;
                            continue;
                        }
                        let key = work_key(&entry, nonce);
                        if pool.seen.lock().await.contains(&entry.header.prev_hash, &key) {
                            pool.stats.lock().await.rejected += 1;
                            let _ = send_line(&mut wr, &serde_json::json!({"id": id, "result": false, "error": "duplicate share"})).await;
                            continue;
                        }
                        let e2 = entry.clone();
                        let h = tokio::task::spawn_blocking(move || pow_hash_patched(&e2, nonce)).await.ok().flatten();
                        let Some(h) = h else {
                            pool.stats.lock().await.rejected += 1;
                            let _ = send_line(&mut wr, &serde_json::json!({"id": id, "result": false, "error": "hash error"})).await;
                            continue;
                        };
                        if !hash_meets_target(&h, &cur_share_target) {
                            pool.stats.lock().await.rejected += 1;
                            let _ = send_line(&mut wr, &serde_json::json!({"id": id, "result": false, "error": "low difficulty / bad share"})).await;
                            continue;
                        }
                        // Marked only now, so bad shares do not fill the set; checked again in case two connections raced.
                        if !pool.seen.lock().await.insert(entry.header.prev_hash, key) {
                            pool.stats.lock().await.rejected += 1;
                            let _ = send_line(&mut wr, &serde_json::json!({"id": id, "result": false, "error": "duplicate share"})).await;
                            continue;
                        }
                        vd_shares += 1;
                        let is_block = hash_meets_target(&h, &entry.tpl.target);
                        agents::seen(addr, &worker);
                        liveips::seen(addr, &peer);
                        let status = pool.on_valid_share(addr, &worker, &entry, nonce, h, is_block, target_weight(&cur_share_target)).await;
                        let _ = send_line(&mut wr, &serde_json::json!({"id": id, "result": true, "error": null, "status": status})).await;
                    }
                    Some(m) if extension_reply(m, &id, &v["params"]).is_some() => {
                        if let Some(r) = extension_reply(m, &id, &v["params"]) {
                            let _ = send_line(&mut wr, &r).await;
                        }
                    }
                    Some("kobold.ping") => {
                        // our monitor (kobold_watch): same answer as our other pools, no log line
                        let _ = send_line(&mut wr, &serde_json::json!({"id": id, "jsonrpc": "2.0", "result": null,
                            "error": {"code": -1, "message": "unknown method"}})).await;
                    }
                    other => {
                        let m: String = other.unwrap_or("").chars().filter(|c| !c.is_control() && *c != '"').take(60).collect();
                        tracing::info!("session {sid} {peer} unknown method \"{m}\"");
                        if !id.is_null() {
                            // XMRig / xmrig-proxy send "login": tell them what to use (JSON-RPC error object, which XMRig prints).
                            let _ = send_line(&mut wr, &serde_json::json!({"id": id, "jsonrpc": "2.0", "result": null,
                                "error": {"code": -1, "message": UNSUPPORTED_MSG}})).await;
                        }
                    }
                }
            }
            // PPLNS: shared job updates
            changed = pplns_rx.changed(), if mode == Mode::Pplns && payout.is_some() => {
                if changed.is_err() { break; }
                let j = pplns_rx.borrow_and_update().clone();
                if let Some(j) = j {
                    cur_share_target = pool.share_target(&j.tpl.target, shift);
                    send_job(&mut wr, &j, &cur_share_target).await;
                    cur_job = Some(j);
                }
            }
            // SOLO: new tip (block or reorg) => fresh own template
            changed = tip_rx.changed(), if mode == Mode::Solo && payout.is_some() => {
                if changed.is_err() { break; }
                tip_rx.borrow_and_update();
                if let Some(ref addr) = payout {
                    if let Ok(j) = pool.build_job(addr, Mode::Solo).await {
                        let j = Arc::new(j);
                        cur_share_target = pool.share_target(&j.tpl.target, shift);
                        send_job(&mut wr, &j, &cur_share_target).await;
                        cur_job = Some(j);
                        job_made = now_unix();
                    }
                }
            }
            // periodic: solo template refresh (mempool txs / timestamp) + vardiff for both modes
            _ = ticker.tick() => {
                if payout.is_none() && opened.elapsed() >= limits::LOGIN_TIMEOUT {
                    why = "no login within 60 s";
                    break;
                }
                if last_line.elapsed() >= Duration::from_secs(IDLE_S) {
                    why = "idle 3600 s";
                    break;
                }
                if let Some(ref addr) = payout {
                    if mode == Mode::Solo && now_unix().saturating_sub(job_made) >= pool.job_refresh_secs {
                        if let Ok(j) = pool.build_job(addr, Mode::Solo).await {
                            let j = Arc::new(j);
                            cur_share_target = pool.share_target(&j.tpl.target, shift);
                            send_job(&mut wr, &j, &cur_share_target).await;
                            cur_job = Some(j);
                        }
                        job_made = now_unix();
                    }
                    if pool.vardiff && now_unix().saturating_sub(vd_window_start) >= 20 {
                        let rate = vd_shares as f64 / 20.0; // shares/sec
                        let desired = 0.2_f64; // ~1 share / 5s
                        if rate > desired * 2.0 { shift = shift.saturating_sub(1); }
                        else if rate < desired / 2.0 { shift = (shift + 1).min(40); }
                        vd_window_start = now_unix();
                        vd_shares = 0;
                        if let Some(ref j) = cur_job {
                            let nt = pool.share_target(&j.tpl.target, shift);
                            if nt != cur_share_target {
                                cur_share_target = nt;
                                let _ = send_line(&mut wr, &serde_json::json!({"id": null, "method": "mining.set_target", "params": [hex::encode(cur_share_target)]})).await;
                            }
                        }
                    }
                }
            }
        }
        if wr.dead {
            why = "write failed or timed out";
            break;
        }
    }
    let who = payout.as_deref().map(|a| format!("{a}.{worker}")).unwrap_or_else(|| "-".into());
    pool.live.fetch_sub(1, Ordering::Relaxed);
    tracing::info!("session {sid} {peer} closed ({who}) reason: {why}");
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    std::fs::create_dir_all(&args.data_dir).ok();
    // Everything we log goes to stdout and <data-dir>/pool.log (kick_watch reads the session lines).
    let plog = std::fs::OpenOptions::new().create(true).append(true).open(args.data_dir.join("pool.log"))
        .with_context(|| "open pool.log")?;
    {
        use tracing_subscriber::fmt::writer::MakeWriterExt;
        tracing_subscriber::fmt().with_max_level(tracing::Level::INFO).with_ansi(false)
            .with_writer(std::io::stdout.and(std::sync::Mutex::new(plog))).init();
    }
    agents::start(args.data_dir.clone());
    liveips::start(args.data_dir.clone());
    let _ = std::fs::write(args.data_dir.join("pool-config.json"), "{\n  \"fee_percent\": 0.0\n}\n");
    korsis_cryptography::Address::from_krss_string(&args.pool_address)
        .map_err(|_| anyhow!("invalid --pool-address"))?;

    let (job_tx, _) = watch::channel(None);
    let (tip_tx, _) = watch::channel(Tip::default());
    let pool = Arc::new(Pool {
        rpc: args.node_rpc.trim_end_matches('/').to_string(),
        pool_address: args.pool_address.clone(),
        limit: share_limit(args.devnet),
        sessions: AtomicU64::new(0),
        live: AtomicU64::new(0),
        started: now_unix(),
        node_ok: std::sync::atomic::AtomicBool::new(false),
        peers: AtomicU64::new(0),
        round_work: Mutex::new(0.0),
        recent: Mutex::new(VecDeque::new()),
        pplns_window: args.pplns_window,
        data_dir: args.data_dir.clone(),
        vardiff: args.vardiff,
        start_shift: args.start_shift,
        job_refresh_secs: args.job_refresh_secs.max(1),
        job_counter: AtomicU64::new(0),
        jobs: Mutex::new(HashMap::new()),
        seen: Mutex::new(dedupe::Seen::new()),
        pplns_shares: Mutex::new(restore_window(&args.data_dir, args.pplns_window)),
        files: Mutex::new(Files::default()),
        stats: Mutex::new(Stats::default()),
        tip: tip_tx,
        pplns_job: job_tx,
    });

    // Tip poller: GET /api/v1/mining-info; any tip_hash change => new work (block or reorg).
    {
        let pool = pool.clone();
        let poll = Duration::from_millis(args.poll_ms.max(100));
        tokio::spawn(async move {
            loop {
                let rpc = pool.rpc.clone();
                match tokio::task::spawn_blocking(move || node_tip(&rpc)).await {
                    Ok(Ok((t, peers))) => {
                        pool.node_ok.store(true, Ordering::Relaxed);
                        pool.peers.store(peers, Ordering::Relaxed);
                        let old = pool.tip.borrow().clone();
                        if t.hash != old.hash {
                            // Reorg = the tip did not grow, or our old tip is no longer on the chain.
                            let reorg = !old.hash.is_empty()
                                && (t.height <= old.height || {
                                    let rpc = pool.rpc.clone();
                                    let h = old.height;
                                    let canon = tokio::task::spawn_blocking(move || {
                                        http_get(&format!("{rpc}/api/v1/block/{h}"))
                                    }).await;
                                    match canon {
                                        Ok(Ok((200, v))) => v["pow_hash"].as_str() != Some(old.hash.as_str()),
                                        _ => false,
                                    }
                                });
                            if reorg {
                                pool.stats.lock().await.reorgs += 1;
                                tracing::warn!("REORG: tip #{} {}.. -> #{} {}.. (new work, old jobs stale)",
                                    old.height, &old.hash[..12.min(old.hash.len())], t.height, &t.hash[..12]);
                            }
                            pool.tip.send_replace(t);
                        }
                    }
                    Ok(Err(e)) => { pool.node_ok.store(false, Ordering::Relaxed); tracing::warn!("tip poll: {e}") }
                    Err(e) => tracing::warn!("tip poll join: {e}"),
                }
                tokio::time::sleep(poll).await;
            }
        });
    }

    // PPLNS job builder: on tip change, or every job_refresh_secs.
    {
        let pool = pool.clone();
        tokio::spawn(async move {
            let mut tip_rx = pool.tip.subscribe();
            loop {
                match pool.build_job(&pool.pool_address.clone(), Mode::Pplns).await {
                    Ok(j) => {
                        pool.pplns_job.send_replace(Some(Arc::new(j)));
                    }
                    Err(e) => {
                        tracing::warn!("pplns template: {e}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                }
                let refresh = Duration::from_secs(pool.job_refresh_secs);
                tokio::select! {
                    r = tip_rx.changed() => { if r.is_err() { break; } tip_rx.borrow_and_update(); }
                    _ = tokio::time::sleep(refresh) => {}
                }
            }
        });
    }

    // stats line
    {
        let pool = pool.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(15));
            loop {
                iv.tick().await;
                let st = pool.stats.lock().await;
                let w = pool.pplns_shares.lock().await.len();
                let tip = pool.tip.borrow().clone();
                tracing::info!(
                    "stats: tip #{} | {} shares, {} stale, {} rejected | {} blocks, {} lost races | {} reorgs | pplns window {}",
                    tip.height, st.shares, st.stale, st.rejected, st.blocks, st.block_stale, st.reorgs, w
                );
                // stats.json for the site and kobold_watch (same shape as our other pools), tmp + rename.
                let now = now_unix();
                let win = (now.saturating_sub(pool.started)).clamp(60, 600) as f64;
                let mut rec = pool.recent.lock().await;
                while rec.front().is_some_and(|r| now.saturating_sub(r.0) > 600) { rec.pop_front(); }
                let mut per: std::collections::BTreeMap<String, (f64, f64, std::collections::BTreeMap<String, f64>)> = Default::default();
                let mut total = 0.0;
                for (ts, a, wk, solo, work) in rec.iter() {
                    if (now.saturating_sub(*ts) as f64) > win { continue; }
                    let e = per.entry(a.clone()).or_default();
                    e.0 += work;
                    if *solo { e.1 += work; }
                    *e.2.entry(wk.clone()).or_default() += work;
                    total += work;
                }
                drop(rec);
                let miners: Vec<serde_json::Value> = per.iter().map(|(a, (wsum, solo, ws))| serde_json::json!({
                    "addr": a, "hashrate": wsum / win, "solo_hashrate": solo / win, "solo": *solo > 0.0 && solo >= wsum,
                    "workers": ws.iter().map(|(n, x)| serde_json::json!({"name": n, "hashrate": x / win})).collect::<Vec<_>>(),
                })).collect();
                let (net_work, job_age) = match pool.pplns_job.borrow().as_ref() {
                    Some(j) => (target_weight(&j.tpl.target) as f64, now.saturating_sub(j.tpl.header.timestamp)),
                    None => (0.0, 0),
                };
                let peers = pool.peers.load(Ordering::Relaxed);
                let round = *pool.round_work.lock().await;
                let body = serde_json::json!({
                    "name": "korsis-pool", "updated": now, "started": pool.started, "height": tip.height,
                    "hashrate": total / win, "miners": miners, "network_work_per_block": net_work, "difficulty": net_work,
                    "node_online": pool.node_ok.load(Ordering::Relaxed), "peer_online": peers > 0, "peers": peers,
                    "pool_address": pool.pool_address, "accepted": st.shares, "rejected": st.rejected + st.stale,
                    "blocks_accepted": st.blocks, "blocks_submitted": st.blocks + st.block_stale,
                    "sessions": pool.live.load(Ordering::Relaxed), "fee_percent": 0.0, "solo_fee_percent": 0.0,
                    "unit": "H/s", "job_age_s": job_age, "round_effort": if net_work > 0.0 { round / net_work } else { 0.0 },
                });
                drop(st);
                let tmp = pool.data_dir.join("stats.json.tmp");
                if std::fs::write(&tmp, serde_json::to_vec_pretty(&body).unwrap_or_default()).is_ok() {
                    let _ = std::fs::rename(&tmp, pool.data_dir.join("stats.json"));
                }
            }
        });
    }

    let pplns = TcpListener::bind((args.bind.as_str(), args.pplns_port)).await
        .with_context(|| format!("bind pplns {}:{}", args.bind, args.pplns_port))?;
    let solo = TcpListener::bind((args.bind.as_str(), args.solo_port)).await
        .with_context(|| format!("bind solo {}:{}", args.bind, args.solo_port))?;
    tracing::info!("Kobold Korsis pool v0.2.9: PPLNS :{} SOLO :{} -> node {} (official REST mining API)",
        args.pplns_port, args.solo_port, args.node_rpc);

    let p1 = pool.clone();
    let pplns_task = tokio::spawn(async move {
        loop {
            if let Ok((s, peer)) = pplns.accept().await {
                match limits::conns().admit(peer.ip()) {
                    Ok(slot) => {
                        let pool = p1.clone();
                        tokio::spawn(async move {
                            let _slot = slot;
                            handle_conn(pool, s, Mode::Pplns).await
                        });
                    }
                    Err(why) => {
                        if limits::conns().log_due() {
                            tracing::info!("connection from {} refused: {why}", peer.ip());
                        }
                    }
                }
            }
        }
    });
    let p2 = pool.clone();
    let solo_task = tokio::spawn(async move {
        loop {
            if let Ok((s, peer)) = solo.accept().await {
                match limits::conns().admit(peer.ip()) {
                    Ok(slot) => {
                        let pool = p2.clone();
                        tokio::spawn(async move {
                            let _slot = slot;
                            handle_conn(pool, s, Mode::Solo).await
                        });
                    }
                    Err(why) => {
                        if limits::conns().log_due() {
                            tracing::info!("connection from {} refused: {why}", peer.ip());
                        }
                    }
                }
            }
        }
    });
    let _ = tokio::join!(pplns_task, solo_task);
    Ok(())
}

/// v0.2.6: login -> (address, worker). params[0] is the address, or "address.worker" / "address+worker" (first
/// '.' or '+'); the worker from params[0] is used when params[1] is empty, "x" or missing. None = not an address.
/// 19 Dec 2026: the address is returned in its one canonical form (all lowercase), so "Krss1_.." / "KRSS1_.." or
/// upper-case hex logs in as the same miner. A Korsis address is "krss1_" + 64 hex = 32 raw bytes, no case checksum,
/// so lowercasing never changes which address it is; the worker keeps its case.
fn split_login(p0: &str, p1: &str) -> Option<(String, String)> {
    let canon = |a: &str| {
        let l = a.to_ascii_lowercase();
        korsis_cryptography::Address::from_krss_string(&l).is_ok().then_some(l)
    };
    if let Some(a) = canon(p0) {
        return Some((a, p1.to_string()));
    }
    let (a, w) = p0.split_once(['.', '+'])?;
    let a = canon(a)?;
    let worker = if p1.is_empty() || p1 == "x" { w } else { p1 };
    Some((a, worker.to_string()))
}

/// tglink 17 Dec 2026: params[1] (worker / password) without its "tg=123456" part (the Telegram code, see liveips),
/// so the code never becomes the worker name: "x,tg=123456" -> "x", "rig1,tg=123456" -> "rig1", "tg=123456" -> "".
fn without_tg_code(p1: &str) -> String {
    if liveips::tg_code(p1).is_none() {
        return p1.to_string();
    }
    p1.split(|c: char| c == ',' || c == ';' || c == '&' || c == '|' || c.is_whitespace())
        .filter(|part| !part.is_empty() && liveips::tg_code(part).is_none())
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod login_tests {
    use super::{split_login, without_tg_code};

    /// tglink 17 Dec 2026: a Telegram code in params[1] does not change the worker.
    #[test]
    fn tg_code_is_not_the_worker() {
        assert_eq!(split_login(&format!("{A}.rig1"), &without_tg_code("x,tg=123456")), Some((A.into(), "rig1".into())));
        assert_eq!(split_login(&format!("{A}.rig1"), &without_tg_code("tg=123456")), Some((A.into(), "rig1".into())));
        assert_eq!(split_login(A, &without_tg_code("rig2,tg=123456")), Some((A.into(), "rig2".into())));
        assert_eq!(without_tg_code("rig 3"), "rig 3");
        assert_eq!(without_tg_code("x"), "x");
    }
    const A: &str = "krss1_1b8afa0562ced674fad66a5a231dbd77a78cca5423756b29fb048138206c78c5";

    /// 16 Dec 2026: "address.worker" logins are accepted, garbage still refused.
    #[test]
    fn address_worker_logins() {
        assert_eq!(split_login(A, "rig1"), Some((A.into(), "rig1".into())));
        assert_eq!(split_login(A, ""), Some((A.into(), "".into())));
        assert_eq!(split_login(&format!("{A}.macprobe"), ""), Some((A.into(), "macprobe".into())));
        assert_eq!(split_login(&format!("{A}.macprobe"), "x"), Some((A.into(), "macprobe".into())));
        assert_eq!(split_login(&format!("{A}+rig2"), ""), Some((A.into(), "rig2".into())));
        assert_eq!(split_login(&format!("{A}.macprobe"), "rig9"), Some((A.into(), "rig9".into())));
        assert_eq!(split_login(&format!("{A}.a.b"), ""), Some((A.into(), "a.b".into())));
        assert_eq!(split_login("krss1_123.rig", ""), None);
        assert_eq!(split_login("4Abc.rig", "x"), None);
        assert_eq!(split_login("", ""), None);
        assert_eq!(split_login(".rig", ""), None);
        assert_eq!(split_login(&format!("{A}x.rig"), ""), None);
    }

    /// 19 Dec 2026: "Krss1_" / "KRSS1_" / upper-case hex log in as the lowercase address; worker case kept.
    #[test]
    fn address_case_is_normalised() {
        let mixed = format!("Krss1_{}", &A[6..]);
        let upper = A.to_ascii_uppercase();
        assert_eq!(split_login(&mixed, "Rig1"), Some((A.into(), "Rig1".into())));
        assert_eq!(split_login(&upper, ""), Some((A.into(), "".into())));
        assert_eq!(split_login(&format!("{mixed}.RigA"), "x"), Some((A.into(), "RigA".into())));
        assert_eq!(split_login(&format!("{upper}+Solo2"), ""), Some((A.into(), "Solo2".into())));
        assert_eq!(split_login(&format!("KRSS1_{}", &A[6..69]), ""), None);
        assert_eq!(split_login(&format!("KRSS2_{}", &A[6..]), ""), None);
        assert_eq!(split_login(&format!("Krss1_{}g", &A[6..69]), ""), None);
    }
}

#[cfg(test)]
mod methods_tests {
    use super::extension_reply;
    use serde_json::{json, Value};

    /// 16 Dec 2026: stratum extensions keep the miner; other protocols' methods stay with the korsis-miner error.
    #[test]
    fn extension_methods_answered_other_protocols_not() {
        let id = json!(4);
        assert_eq!(extension_reply("mining.hashgate", &id, &json!({"miner": "suprminer", "protocol": 1})),
                   Some(json!({"id": 4, "result": null, "error": [20, "Not supported", null]})));
        assert_eq!(extension_reply("mining.configure", &id, &json!([["version-rolling", "minimum-difficulty"], {"version-rolling.mask": "1fffe000"}])),
                   Some(json!({"id": 4, "result": {"version-rolling": false, "minimum-difficulty": false}, "error": null})));
        assert_eq!(extension_reply("mining.configure", &id, &json!([])), Some(json!({"id": 4, "result": {}, "error": null})));
        for m in ["mining.suggest_difficulty", "mining.suggest_target", "mining.extranonce.subscribe", "mining.multi_version",
                  "mining.hashrate", "eth_submitHashrate"] {
            assert_eq!(extension_reply(m, &id, &json!([1])), Some(json!({"id": 4, "result": true, "error": null})), "{m}");
        }
        for m in ["mining.ping", "ping"] {
            assert_eq!(extension_reply(m, &id, &Value::Null), Some(json!({"id": 4, "result": "pong", "error": null})), "{m}");
        }
        assert_eq!(extension_reply("keepalived", &id, &json!({"id": "x"})), Some(json!({"id": 4, "result": {"status": "KEEPALIVED"}, "error": null})));
        for m in ["login", "eth_submitLogin", "eth_getWork", "kobold.ping", "mining.subscribe", "mining.authorize", "mining.submit", "mining.hashgate.hello"] {
            assert_eq!(extension_reply(m, &id, &json!([])), None, "{m}");
        }
    }
}

#[cfg(test)]
mod pplns_persist_tests {
    use super::*;

    const A: &str = "krss1_aaaa";
    const B: &str = "krss1_bbbb";
    const C: &str = "krss1_cccc";
    const S: &str = "krss1_solo";

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("korsis-pplns-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("shares.jsonl")
    }

    /// Deterministic share stream: (addr, mode, weight); about 1 in 3 is solo.
    fn stream(len: usize) -> Vec<(&'static str, Mode, u64)> {
        let mut x: u64 = 0x9e3779b97f4a7c15;
        (0..len).map(|_| {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            let w = [216u64, 432, 864, 1728, 3456, 6912][(x % 6) as usize];
            match (x >> 8) % 6 {
                0 | 1 => (A, Mode::Pplns, w),
                2 => (B, Mode::Pplns, w),
                3 => (C, Mode::Pplns, w * 3),
                _ => (S, Mode::Solo, w),
            }
        }).collect()
    }

    /// What on_valid_share does for one share: the line in the file, PPLNS ones into the window.
    fn feed(path: &std::path::Path, win: &mut VecDeque<(String, u64)>, s: &(&str, Mode, u64), n: usize, i: u64) {
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
        writeln!(f, "{}", share_line(1_797_000_000 + i, s.0, s.1, 5000 + i / 40, false, s.2, "rig")).unwrap();
        if s.1 == Mode::Pplns {
            push_window(win, s.0, s.2, n);
        }
    }

    /// Restart mid-round = the same window and the same block split as no restart (window full and not yet full),
    /// for every read chunk size.
    #[test]
    fn restart_mid_round_gives_identical_split() {
        let n = 1000;
        let reward = 5_000_000_000u64 + 12_345;
        let sh = stream(4000);
        for restart_at in [0usize, 1, 150, 999, 1500, 2717, 3999] {
            let p_ref = tmp(&format!("ref{restart_at}"));
            let p = tmp(&format!("rs{restart_at}"));
            let mut ref_win = VecDeque::new();
            let mut win = VecDeque::new();
            for (i, s) in sh.iter().enumerate() {
                if i == restart_at {
                    for chunk in [7u64, 230, 4096, 1 << 20] {
                        let t = read_window_tail(&p, n, chunk).unwrap();
                        assert_eq!(t.window, win, "restart at {restart_at}, chunk {chunk}");
                        assert!(!t.torn_tail && t.bad == 0);
                    }
                    win = restore_window(p.parent().unwrap(), n); // the pool forgets everything else
                    assert_eq!(split_window(&win, reward), split_window(&ref_win, reward), "right after restart {restart_at}");
                }
                feed(&p_ref, &mut ref_win, s, n, i as u64);
                feed(&p, &mut win, s, n, i as u64);
                if i % 97 == 0 || i == sh.len() - 1 {
                    assert_eq!(win, ref_win, "share {i}, restart at {restart_at}");
                    let split = split_window(&win, reward);
                    assert_eq!(split, split_window(&ref_win, reward));
                    assert_eq!(split.values().sum::<u64>(), if win.is_empty() { 0 } else { reward });
                    assert!(!split.contains_key(S));
                }
            }
            // a second restart at the end also gives the same window
            assert_eq!(restore_window(p.parent().unwrap(), n), ref_win);
            assert_eq!(ref_win.len(), n);
        }
    }

    /// Missing / empty / junk-only files give an empty window; junk, old-format and torn lines are handled.
    #[test]
    fn empty_and_corrupt_files() {
        let p = tmp("missing");
        let t = read_window_tail(&p, 1000, 1 << 20).unwrap();
        assert!(t.window.is_empty() && !t.torn_tail);

        std::fs::write(&p, b"").unwrap();
        assert!(read_window_tail(&p, 1000, 1 << 20).unwrap().window.is_empty());
        std::fs::write(&p, b"\n\n\n").unwrap();
        assert!(read_window_tail(&p, 1000, 1 << 20).unwrap().window.is_empty());

        // junk only, no line end at all (= one torn line)
        std::fs::write(&p, vec![0xFFu8; 300_000]).unwrap();
        for chunk in [5u64, 4096, 1 << 20] {
            let t = read_window_tail(&p, 1000, chunk).unwrap();
            assert!(t.window.is_empty() && t.torn_tail, "chunk {chunk}");
        }

        // good lines, junk lines, an old 0.2.1 line (no worker/work), a pplns line without diff, a torn last line
        let good = |a: &str, d: u64| share_line(1, a, Mode::Pplns, 7, false, d, "w").to_string();
        let mut body = String::new();
        body += &format!("{}\n", r#"{"addr":"krss1_old","block":false,"diff":2076,"height":22,"mode":"pplns","ts":1797176150}"#);
        body += &format!("{}\n", good(A, 100));
        body += "garbage {not json\n";
        body += &format!("{}\n", "\u{0}\u{1}binary\u{7f} \"pplns\" junk");
        body += &format!("{}\n", r#"{"addr":"krss1_nodiff","mode":"pplns","ts":3}"#);
        body += &format!("{}\n", "x".repeat(200_000)); // over-long junk line
        body += &format!("{}\n", good(B, 200));
        body += &format!("{}\n", share_line(2, S, Mode::Solo, 7, false, 999, "w"));
        body += &good(C, 300)[..40]; // cut-off write
        std::fs::write(&p, &body).unwrap();
        for chunk in [3u64, 64, 4096, 1 << 20] {
            let t = read_window_tail(&p, 1000, chunk).unwrap();
            let want: VecDeque<(String, u64)> =
                [("krss1_old", 2076), (A, 100), (B, 200)].iter().map(|(a, d)| (a.to_string(), *d)).collect();
            assert_eq!(t.window, want, "chunk {chunk}");
            assert!(t.torn_tail, "chunk {chunk}");
            assert_eq!(t.bad, 2, "chunk {chunk}"); // the "pplns" junk line + the line without diff
        }
        // window of 2 = the newest two pplns lines
        let t = read_window_tail(&p, 2, 64).unwrap();
        assert_eq!(t.window, VecDeque::from(vec![(A.to_string(), 100), (B.to_string(), 200)]));

        // start-up ends the torn line, so the next share is a clean line and is read back
        let w = restore_window(p.parent().unwrap(), 1000);
        assert_eq!(w.len(), 3);
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        writeln!(f, "{}", good(C, 300)).unwrap();
        let t = read_window_tail(&p, 1000, 64).unwrap();
        assert!(!t.torn_tail);
        assert_eq!(t.window.back(), Some(&(C.to_string(), 300)));
        assert_eq!(t.window.len(), 4);
    }

    /// Solo shares never enter the window, also when they are most of the file.
    #[test]
    fn solo_shares_ignored() {
        let p = tmp("solo");
        let mut body = String::new();
        for i in 0..5000u64 {
            body += &format!("{}\n", share_line(i, S, Mode::Solo, 1, i % 50 == 0, 864, "s"));
            if i % 1000 == 0 {
                body += &format!("{}\n", share_line(i, A, Mode::Pplns, 1, false, 432, "a"));
            }
        }
        std::fs::write(&p, &body).unwrap();
        let t = read_window_tail(&p, 1000, 4096).unwrap();
        assert_eq!(t.window, VecDeque::from(vec![(A.to_string(), 432); 5]));
        assert_eq!(split_window(&t.window, 1000), HashMap::from([(A.to_string(), 1000)]));
        // only solo lines: empty window
        let body: String = (0..300).map(|i| format!("{}\n", share_line(i, S, Mode::Solo, 1, false, 864, "s"))).collect();
        std::fs::write(&p, body).unwrap();
        assert!(read_window_tail(&p, 1000, 128).unwrap().window.is_empty());
    }

    /// Big file: only the tail is read (a 1000-share window out of ~100 MB takes a few chunks).
    #[test]
    fn big_file_reads_only_the_tail() {
        let p = tmp("big");
        let line = format!("{}\n", share_line(1, A, Mode::Pplns, 1, false, 864, "rig"));
        let mut f = std::fs::File::create(&p).unwrap();
        let block = line.repeat(10_000);
        for _ in 0..40 { f.write_all(block.as_bytes()).unwrap(); } // 400k lines
        drop(f);
        let t0 = std::time::Instant::now();
        let t = read_window_tail(&p, 1000, 1 << 20).unwrap();
        assert_eq!(t.window.len(), 1000);
        assert!(t.lines < 10_000, "read {} lines", t.lines);
        assert!(t0.elapsed() < Duration::from_secs(2));
    }
}

#[cfg(test)]
mod replay_tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    const ADDR: &str = "krss1_1b8afa0562ced674fad66a5a231dbd77a78cca5423756b29fb048138206c78c5";

    fn one() -> [u8; 32] {
        let mut t = [0u8; 32];
        t[31] = 1;
        t
    }

    /// A job on parent `[prev; 32]`: tiny Argon2 cost, block target zero (so a share is never a block).
    fn job(id: &str, prev: u8) -> Arc<JobEntry> {
        let header: BlockHeader = serde_json::from_value(serde_json::json!({
            "height": 10, "prev_hash": ([prev; 32].to_vec()), "tx_root": ([0u8; 32].to_vec()), "witness_root": ([0u8; 32].to_vec()),
            "state_root": ([0u8; 32].to_vec()), "timestamp": 1_800_000_000u64, "target": ([0u8; 32].to_vec()), "nonce": 0,
            "miner": ([1u8; 32].to_vec()),
        }))
        .expect("header");
        let mut bytes = vec![prev; 64];
        bytes[0..16].fill(0);
        let tpl = Template {
            header: header.clone(), bytes: bytes.clone(), ts_off: 0, nonce_off: 8, salt: vec![7; 16], target: one(),
            memory_kib: 8, iterations: 1, transactions: serde_json::json!([]), min_ts_excl: 0, max_ts_incl: u64::MAX,
            reward_quanta: 1, fees_quanta: 0,
        };
        Arc::new(JobEntry { id: id.into(), mode: Mode::Pplns, prev_hex: hex::encode([prev; 32]), header, bytes, tpl: Arc::new(tpl) })
    }

    fn pool() -> Arc<Pool> {
        let dir = std::env::temp_dir().join(format!("korsis-replay-{}-{}", std::process::id(), now_unix()));
        std::fs::create_dir_all(&dir).unwrap();
        let (job_tx, _) = watch::channel(None);
        let (tip_tx, _) = watch::channel(Tip { height: 9, hash: hex::encode([2u8; 32]) });
        Arc::new(Pool {
            rpc: "http://127.0.0.1:9".into(), pool_address: ADDR.into(), limit: share_limit(false), pplns_window: 100,
            data_dir: dir, vardiff: false, start_shift: 250, job_refresh_secs: 30, job_counter: AtomicU64::new(0),
            jobs: Mutex::new(HashMap::new()), seen: Mutex::new(dedupe::Seen::new()), pplns_shares: Mutex::new(VecDeque::new()), sessions: AtomicU64::new(0),
            live: AtomicU64::new(0), started: now_unix(), node_ok: std::sync::atomic::AtomicBool::new(true),
            peers: AtomicU64::new(1), round_work: Mutex::new(0.0), recent: Mutex::new(VecDeque::new()),
            files: Mutex::new(Files::default()), stats: Mutex::new(Stats::default()), tip: tip_tx, pplns_job: job_tx,
        })
    }

    struct Miner {
        r: tokio::io::Lines<BufReader<tokio::net::tcp::OwnedReadHalf>>,
        w: tokio::net::tcp::OwnedWriteHalf,
    }

    impl Miner {
        async fn connect(p: &Arc<Pool>) -> Miner {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(handle_conn(p.clone(), s, Mode::Pplns));
            let (r, w) = c.into_split();
            Miner { r: BufReader::new(r).lines(), w }
        }

        /// Sends a request and returns its reply (notifications skipped).
        async fn ask(&mut self, id: u64, method: &str, params: serde_json::Value) -> serde_json::Value {
            let line = format!("{}\n", serde_json::json!({"id": id, "method": method, "params": params}));
            self.w.write_all(line.as_bytes()).await.unwrap();
            loop {
                let l = tokio::time::timeout(Duration::from_secs(20), self.r.next_line()).await.unwrap().unwrap().unwrap();
                let v: serde_json::Value = serde_json::from_str(&l).unwrap();
                if v["id"] == serde_json::json!(id) {
                    return v;
                }
            }
        }
    }

    fn good_nonce(p: &Pool, j: &JobEntry) -> u64 {
        let share = p.share_target(&j.tpl.target, p.start_shift);
        (0u64..).find(|n| hash_meets_target(&pow_hash_patched(j, *n).unwrap(), &share)).unwrap()
    }

    /// The same share sent again (same job, or another job with the same content) is refused, on the same
    /// connection and on another one.
    #[tokio::test]
    async fn a_share_counts_once() {
        let p = pool();
        let (a, b) = (job("a-pplns-0", 2), job("a-pplns-1", 2));
        for j in [&a, &b] {
            p.jobs.lock().await.insert(j.id.clone(), (**j).clone());
        }
        p.pplns_job.send_replace(Some(a.clone()));
        let n = good_nonce(&p, &a).to_string();
        let mut m = Miner::connect(&p).await;
        assert_eq!(m.ask(1, "mining.authorize", serde_json::json!([ADDR, "x"])).await["result"], true);
        assert_eq!(m.ask(2, "mining.submit", serde_json::json!(["w", "a-pplns-0", n])).await["result"], true);
        assert_eq!(m.ask(3, "mining.submit", serde_json::json!(["w", "a-pplns-0", n])).await["error"], "duplicate share");
        assert_eq!(m.ask(4, "mining.submit", serde_json::json!(["w", "a-pplns-1", n])).await["error"], "duplicate share");
        assert_eq!(m.ask(5, "mining.authorize", serde_json::json!([ADDR, "x"])).await["result"], true);
        assert_eq!(m.ask(6, "mining.submit", serde_json::json!(["w", "a-pplns-0", n])).await["error"], "duplicate share");
        let mut other = Miner::connect(&p).await;
        other.ask(1, "mining.authorize", serde_json::json!([ADDR, "x"])).await;
        assert_eq!(other.ask(2, "mining.submit", serde_json::json!(["w", "a-pplns-0", n])).await["error"], "duplicate share");
        assert_eq!(p.stats.lock().await.shares, 1);
        assert_eq!(p.pplns_shares.lock().await.len(), 1);
    }

    /// A line over 16 KB closes the connection instead of filling the memory.
    #[tokio::test]
    async fn an_endless_line_closes_the_connection() {
        let mut m = Miner::connect(&pool()).await;
        let _ = m.w.write_all(&vec![b'x'; 40_000]).await;
        let end = tokio::time::timeout(Duration::from_secs(5), m.r.next_line()).await.expect("closed");
        assert!(matches!(end, Ok(None) | Err(_)));
    }
}
