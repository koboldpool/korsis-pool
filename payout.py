#!/usr/bin/env python3
"""Kobold Pool payout for Korsis (KRSS).

v0.4.1 (16 Dec 2026): ledger corrections. payout-state.json "adjustments" = list of
{id, ts, note, block (hash or absent), moves {addr: +/-quanta}}; the moves of one correction sum to exactly 0 (else
payouts HOLD), so the money check does not move. A correction with a block counts only once that block has matured
(never when it is orphaned); one without a block counts at once. Corrections are added to the credit from blocks, so a
miner's extra goes out with the normal payout (min payout and the miner-pays-fee rule as usual). Copied to
payouts.json "adjustments" for the history. First use: PPLNS windows emptied by pool restarts (13 + 16 Dec).
v0.4.0 (16 Dec 2026): a lost payment re-sends itself,
never twice. Why: 16 Dec our block 4684 was orphaned; the Korsis node does not put a dropped block's txs back
in the mempool and drops later nonces after a gap, so payment nonce 336 vanished and payouts blocked for 2 h.
- Every payment is signed offline with an EXPLICIT nonce (korsis-wallet sign-transfer) and posted by us. Its
  txid (= the payload hash, the signature is not part of it) is computed and stored BEFORE anything is sent.
- Account model: pool account nonce n on the current chain = nonces 0..n-1 are used. One nonce = one payment,
  so re-sending the same to/amount/fee/nonce gives the same txid and can be mined at most once.
- A payment whose nonce is still unused RESEND_AFTER blocks after it was sent (or after a reorg took it off the
  chain) is re-sent IDENTICAL. The rebuilt txid must equal the stored txid and the signed tx must match the
  record, else nothing is sent and payouts HOLD. Several missing payments are re-sent in nonce order.
- A new payment (new nonce) is only made when no payment is waiting for its nonce, and the ledger counts a
  payment as paid from the moment it is written down, so an amount with a payment in flight is never paid again.
- 'confirmed' only when the nonce has been used CONFIRM_DEPTH blocks deep on the current chain. Every run
  re-checks all payments against the pool nonce: one that a reorg took off the chain goes back to 'pending'
  (and is re-sent identical), it is never paid again with a new nonce.
- Only a clear "no" from the node (or a signing failure, which is offline) undoes a new payment. No answer =
  the record stays and the identical tx is re-sent later (the q512 13 Dec overpay came from treating a send
  that had gone out as failed and paying again; here a retry can only ever repeat the same nonce).
- Money check: any drop of (pool balance - unmatured - in flight - owed), a negative value, or a pool nonce
  that no payment record explains stops all payouts ("payouts HOLD") until checked; then one --rebaseline run.
v0.3.1 (13 Dec 2026): network fee comes out of each payment; our own addresses (--keep + pool address) are
never paid; "not enough to pay" prints HOLD.
v0.3.0 (13 Dec 2026): payout protection + payouts.json for the site. v0.2.0 (11 Dec 2026): first version.

Reads the pool's blocks.jsonl ('found' lines; 'result' lines are skipped). A pool block counts once it is
--confirmations deep (default 100) AND still canonical (GET /api/v1/block/<height> has the same pow_hash).
A reorged block is marked orphaned and never paid. Owed = PPLNS credits of matured canonical blocks -
everything already paid (in flight included). Solo blocks are paid by the chain (coinbase -> miner).

State: payout-state.json (matured, orphaned, paid_quanta, payments, solvency). Site: payouts.json.
Payment statuses: sending (written down, node answer unknown), pending (node took it / back after a reorg),
applied (nonce used, < CONFIRM_DEPTH deep), confirmed.

The wallet binary is injected with --wallet-prefix (shell-split); payout.py appends
sign-transfer --keystore K --to ADDR --amount-krss A --fee-quanta F --nonce N --out FILE. The password comes
from the environment (KORSIS_WALLET_PASSWORD), never from the command line. The signed tx is posted to
--node-rpc /api/v1/tx.
"""
import argparse, hashlib, json, os, re, shlex, shutil, struct, subprocess, sys, tempfile, time
import urllib.error, urllib.request
from pathlib import Path
try:
    import fcntl
except ImportError:   # Windows (tests only)
    fcntl = None

QUANTA = 100_000_000
CHAIN_ID_MAINNET = 0x4B52_0000
CHAIN_ID_DEVNET = 0x4B52_0001
SURPLUS_DROP = 0        # quanta: ANY unexplained drop of the money check stops payouts (it has been exactly 0)
CONFIRM_DEPTH = 10      # a payment is done once its nonce has been used 10 blocks deep (~10 min) on the current chain
RESEND_AFTER = 10       # blocks a payment may be missing before its identical tx is sent again (~10 min = one run;
                        # normally mined in 1-2 blocks; an early re-send is harmless: same nonce, same txid)
STUCK_RESENDS = 3       # still missing after this many identical re-sends: STUCK + payouts HOLD (keeps re-sending)
SIGN_TIMEOUT = 60
POST_TIMEOUT = 30


def get_json(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.load(e)
        except Exception:
            return e.code, {}


def rpc_height(node_rpc):
    code, v = get_json(f"{node_rpc}/api/v1/mining-info")
    if code != 200:
        raise RuntimeError(f"mining-info HTTP {code}")
    return int(v["block_height"])


def rpc_block_hash(node_rpc, height):
    code, v = get_json(f"{node_rpc}/api/v1/block/{height}")
    return v.get("pow_hash") if code == 200 else None


def rpc_account(node_rpc, addr):
    """(balance, nonce) from one ledger read on the node."""
    code, v = get_json(f"{node_rpc}/api/v1/balance/{addr}")
    if code != 200:
        raise RuntimeError(f"balance HTTP {code}")
    return int(v["balance_quanta"]), int(v.get("nonce", 0))


def post_tx(node_rpc, body):
    """POST a signed tx. Returns (http code, json). Raises when there is no answer (outcome unknown)."""
    req = urllib.request.Request(f"{node_rpc}/api/v1/tx", data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=POST_TIMEOUT) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.load(e)
        except Exception:
            return e.code, {}


def sign_transfer(prefix, keystore_path, to, amount_q, fee, nonce):
    """Offline-sign a Transfer with an explicit nonce. Returns the signed tx JSON text; nothing is broadcast."""
    d = tempfile.mkdtemp(prefix="krss-tx-")
    out = os.path.join(d, "tx.json")
    argv = prefix + ["sign-transfer", "--keystore", keystore_path, "--to", to, "--amount-krss", krss_str(amount_q),
                     "--fee-quanta", str(fee), "--nonce", str(nonce), "--out", out]
    try:
        res = subprocess.run(argv, capture_output=True, text=True, timeout=SIGN_TIMEOUT)
        if res.returncode != 0:
            raise RuntimeError(f"sign-transfer rc={res.returncode}: {(res.stderr or res.stdout).strip()[-200:]}")
        return Path(out).read_text(encoding="utf-8")
    except subprocess.TimeoutExpired:
        raise RuntimeError("sign-transfer timed out")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def krss_str(q):
    """Exact decimal KRSS (integer math, no float rounding)."""
    q = int(q)
    return ("-" if q < 0 else "") + f"{abs(q) // QUANTA}.{abs(q) % QUANTA:08d}"


fmt = krss_str


def addr_bytes(a):
    if not isinstance(a, str) or not re.fullmatch(r"krss1_[0-9a-f]{64}", a):
        raise ValueError(f"bad KRSS address {a!r}")
    return bytes.fromhex(a[6:])


def transfer_txid(chain_id, signer, fee, nonce, to, amount):
    """Tx id of a Transfer = SHA3-256 of the bincode payload (fixint, little endian): chain_id u64, signer [32],
    fee u64, nonce u64, kind u32 (Transfer = 0), recipient [32], amount u64. The signature is not part of it.
    Checked 16 Dec 2026: reproduces all 341 live payment txids."""
    b = (struct.pack("<Q", chain_id) + addr_bytes(signer) + struct.pack("<QQI", fee, nonce, 0)
         + addr_bytes(to) + struct.pack("<Q", amount))
    return hashlib.sha3_256(b).hexdigest()


def json_addr(v):
    if isinstance(v, list) and len(v) == 32 and all(isinstance(x, int) and 0 <= x < 256 for x in v):
        return "krss1_" + bytes(v).hex()
    if isinstance(v, str) and re.fullmatch(r"(krss1_)?[0-9a-f]{64}", v):
        return v if v.startswith("krss1_") else "krss1_" + v
    raise ValueError(f"unexpected address encoding in signed tx: {str(v)[:40]}")


def signed_fields(signed):
    """The Transfer fields of a signed tx JSON (as korsis-wallet sign-transfer writes it)."""
    pl = signed["payload"]
    tr = pl["kind"]["Transfer"]
    return {"chain_id": int(pl["chain_id"]), "signer": json_addr(pl["signer"]), "fee": int(pl["fee"]),
            "nonce": int(pl["nonce"]), "to": json_addr(tr["recipient"]), "amount": int(tr["amount"])}


def sent_amount(p):
    """What the miner receives on chain (0.3.1+: the network fee comes out of the payment)."""
    return p["amount"] - p.get("fee", 0) if p.get("fee_in_amount") else p["amount"]


def payment_txid(chain_id, pool, p):
    return transfer_txid(chain_id, pool, p["fee"], p["nonce"], p["addr"], sent_amount(p))


def transmit(ctx, p):
    """Sign + post the payment's IDENTICAL tx (its stored to / amount / fee / nonce). Returns (outcome, detail):
    accepted | known (already in the node's mempool) | used (its nonce is already used on chain) |
    refused (the node said no: nothing went out) | signfail (offline, nothing went out) |
    mismatch (rebuilt tx differs from the record: nothing went out) | unknown (no answer: may have gone out) |
    badhash (posted, but the node reports another txid)."""
    want = payment_txid(ctx["chain_id"], ctx["pool"], p)
    if p.get("txid") and p["txid"] != want:
        return "mismatch", f"rebuilt txid {want[:16]}.. differs from the stored txid {p['txid'][:16]}.."
    try:
        text = ctx["sign"](p["addr"], sent_amount(p), p["fee"], p["nonce"])
        f = signed_fields(json.loads(text))
    except Exception as e:
        return "signfail", str(e)[-200:]
    exp = {"chain_id": ctx["chain_id"], "signer": ctx["pool"], "fee": p["fee"], "nonce": p["nonce"],
           "to": p["addr"], "amount": sent_amount(p)}
    got = transfer_txid(**f)
    if f != exp or got != want:
        return "mismatch", f"signed tx ({got[:16]}.., nonce {f.get('nonce')}) differs from the payment record ({want[:16]}..)"
    try:
        code, resp = ctx["post"](text.encode("utf-8"))
    except Exception as e:
        return "unknown", f"no answer from the node: {e}"
    resp = resp if isinstance(resp, dict) else {}
    err = str(resp.get("error", ""))
    if code == 200 and resp.get("accepted") is True:
        if resp.get("tx_hash") not in (None, want):
            return "badhash", f"node took it as {str(resp.get('tx_hash'))[:16]}.., expected {want[:16]}.."
        return "accepted", ""
    if "duplicate transaction" in err:
        return "known", err
    m = re.search(r"invalid nonce: expected (\d+), got (\d+)", err)
    if m and int(m.group(2)) < int(m.group(1)):
        return "used", err
    if resp.get("accepted") is False:
        return "refused", f"HTTP {code}: {err}"[:200]
    return "unknown", f"HTTP {code}: {err or resp}"[:200]


def read_blocks(path):
    """Found blocks, one per hash (pool 0.2.2 also writes 'result' lines; older lines have no 'event')."""
    out, seen = [], set()
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            b = json.loads(line)
        except json.JSONDecodeError:
            continue
        if b.get("event") == "result" or "hash" not in b or b["hash"] in seen:
            continue
        seen.add(b["hash"])
        out.append(b)
    return out


def load_state(path):
    st = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    st.setdefault("matured", {})   # hash -> height (canonical at >= confirmations deep)
    st.setdefault("orphaned", {})  # hash -> height (reorged away; never paid)
    st.setdefault("paid_quanta", {})
    st.setdefault("payments", [])  # {ts, addr, amount, fee, nonce, height, status, txid, fee_in_amount, ...}
    st.setdefault("solvency", {})
    st.setdefault("adjustments", [])  # ledger corrections (0.4.1), see the top of the file
    return st


def save_json(path, obj):
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(json.dumps(obj, indent=2))
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)
    if fcntl:   # the folder too, so the rename survives a power cut
        fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def lock_run(data_dir):
    """One payout run at a time. The lock is held until the returned file is closed; None = another run holds it."""
    f = open(data_dir / "payout.lock", "a")
    if fcntl:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            f.close()
            return None
    return f


def write_site(data_dir, blocks, state, credited):
    """payouts.json in the shape the site reads (same as our other pools)."""
    by_hash = {b["hash"]: b for b in blocks}
    cr = {}
    for h in state["matured"]:
        b = by_hash.get(h)
        if not b:
            continue
        solo = b.get("mode") == "solo"
        cr[h] = {"height": b["height"], "reward": int(b.get("reward_quanta", 0)) + int(b.get("fees_quanta", 0)),
                 "fee": 0, "fee_bp": 0, "mode": b.get("mode", "pplns"),
                 "miners": 1 if solo else len(b.get("credits") or {}), "ts": b.get("ts"), "paid_by_chain": solo}
        if solo:
            cr[h]["finder"] = b.get("finder", "")
    orph = {h: {"height": by_hash[h]["height"], "mode": by_hash[h].get("mode"), "ts": by_hash[h].get("ts")}
            for h in state["orphaned"] if h in by_hash}
    paid = {a: q for a, q in state["paid_quanta"].items() if q > 0}
    balances = {a: max(0, c - int(paid.get(a, 0))) for a, c in credited.items()}
    pays = [{"ts": p["ts"], "addr": p["addr"], "amount": p["amount"],
             "sent": sent_amount(p), "txid": p.get("txid", ""),
             "status": "confirmed" if p["status"] == "confirmed" else "pending", "network_fee": p.get("fee", 0),
             "height": p.get("height")} for p in state["payments"]]
    adj = [{"id": a.get("id"), "ts": a.get("ts"), "note": a.get("note", ""), "block": a.get("block"),
            "applied": not a.get("block") or a["block"] in state["matured"], "moves": a.get("moves", {})}
           for a in state.get("adjustments", [])]
    save_json(data_dir / "payouts.json", {"credited": cr, "orphaned": orph, "balances": balances, "paid": paid,
                                         "payments": pays, "pool_fees": 0, "adjustments": adj})


def reconcile(state, nonce_now, height, block_hash):
    """Payment status from the pool account nonce on the CURRENT chain (nonce n = nonces 0..n-1 used)."""
    hashes = {}

    def bh(h):
        if h not in hashes:
            hashes[h] = block_hash(h)
        return hashes[h]

    for p in state["payments"]:
        st, who = p["status"], f"{fmt(p['amount'])} to {p['addr'][:18]}.. (nonce {p['nonce']})"
        if p["nonce"] < nonce_now:
            if st in ("sending", "pending"):
                p["status"], p["applied_height"], p["applied_hash"] = "applied", height, bh(height)
                print(f"  payment {who} is on the chain")
            elif st == "applied":
                h = int(p.get("applied_height", height))
                if bh(h) is None or bh(h) != p.get("applied_hash"):
                    # the chain changed at or below where we first saw it: count the depth again from here
                    p["applied_height"], p["applied_hash"] = height, bh(height)
                    print(f"  payment {who} still on the chain after a reorg; depth counted again")
                elif height - h >= CONFIRM_DEPTH:
                    p["status"], p["confirmed_height"] = "confirmed", height
                    print(f"  payment {who} confirmed ({CONFIRM_DEPTH}+ blocks deep)")
        elif st in ("applied", "confirmed"):
            p["status"], p["missing_since"] = "pending", height
            p["reorged"] = int(p.get("reorged", 0)) + 1
            p.pop("applied_height", None), p.pop("applied_hash", None), p.pop("confirmed_height", None)
            print(f"  REORG: payment {who} is no longer on the chain (pool nonce {nonce_now}): back to pending; the "
                  f"identical tx (same txid {p.get('txid', '')[:16]}..) is re-sent if it stays missing {RESEND_AFTER} blocks")


def missing_since(p):
    return max(int(p.get("height", 0)), int(p.get("missing_since", 0)), int(p.get("resent_height", 0)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default="./pool-data")
    ap.add_argument("--node-rpc", default="http://127.0.0.1:8547", help="node RPC (reads + tx posts)")
    ap.add_argument("--wallet-rpc", default="http://127.0.0.1:8547", help="unused since 0.4.0 (kept for the unit)")
    ap.add_argument("--keystore", required=True,
                    help="pool keystore as the wallet sees it: a bare filename is resolved under --keystore-dir")
    ap.add_argument("--keystore-dir", default="/w", help="container dir holding the keystore")
    ap.add_argument("--wallet-prefix", default="korsis-wallet", help="base wallet argv (shell-split)")
    ap.add_argument("--chain-id", type=lambda s: int(s, 0), default=CHAIN_ID_MAINNET,
                    help="chain id the txids are computed for (mainnet 0x4B520000, devnet 0x4B520001)")
    ap.add_argument("--pool-address", default="", help="pool wallet address (default: pool_address in stats.json)")
    ap.add_argument("--confirmations", type=int, default=100)
    ap.add_argument("--min-payout-krss", type=float, default=0.1)
    ap.add_argument("--fee-quanta", type=int, default=10_000, help="network fee per payment, taken from the payment")
    ap.add_argument("--keep", action="append", default=[],
                    help="our own address: never paid, its balance stays in the pool wallet (repeatable; the pool address always)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--rebaseline", action="store_true",
                    help="accept the current money check value (and pool nonce) after a check by hand")
    ap.add_argument("--confirm-wait-secs", type=int, default=0,
                    help="after each send, wait (up to N s) for the pool account nonce to move before the next send")
    args = ap.parse_args()

    data_dir = Path(args.data_dir)
    lock = None
    if not args.dry_run:
        lock = lock_run(data_dir)
        if lock is None:
            print("payout: another payout run is going; nothing done")
            return 1
    try:
        return run(args, data_dir)
    finally:
        if lock:
            lock.close()


def run(args, data_dir):
    blocks = read_blocks(data_dir / "blocks.jsonl")
    state = load_state(data_dir / "payout-state.json")
    min_quanta = int(round(args.min_payout_krss * QUANTA))
    pool_addr = args.pool_address
    if not pool_addr:
        try:
            pool_addr = json.loads((data_dir / "stats.json").read_text(encoding="utf-8")).get("pool_address", "")
        except Exception:
            pool_addr = ""
    if not pool_addr:
        print("payout: no pool address (--pool-address or stats.json): payouts HOLD", file=sys.stderr)
        return 1
    keep = set(args.keep) | {pool_addr}
    prefix = shlex.split(args.wallet_prefix)
    keystore_path = args.keystore if "/" in args.keystore else f"{args.keystore_dir.rstrip('/')}/{args.keystore}"
    ctx = {"chain_id": args.chain_id, "pool": pool_addr,
           "sign": lambda to, amt, fee, n: sign_transfer(prefix, keystore_path, to, amt, fee, n),
           "post": lambda body: post_tx(args.node_rpc, body)}
    block_hash = lambda h: rpc_block_hash(args.node_rpc, h)

    def save():
        if not args.dry_run:
            save_json(data_dir / "payout-state.json", state)

    try:
        balance, nonce = rpc_account(args.node_rpc, pool_addr)
        height = rpc_height(args.node_rpc)   # read after the account: the tx that moved the nonce is <= height
    except Exception as e:
        print(f"payout: cannot read the node at {args.node_rpc}: {e}", file=sys.stderr)
        return 1
    print(f"payout: tip height {height}, confirmations {args.confirmations}, min payout {args.min_payout_krss} KRSS, "
          f"pool balance {fmt(balance)} nonce {nonce}")

    # 1. Payments: the pool account nonce on the current chain tells which ones are on it.
    reconcile(state, nonce, height, block_hash)

    # 2. Mature + canonical check for every block not settled yet.
    new_mature, new_orphan, waiting, uncredited = 0, 0, 0, 0
    for b in blocks:
        h, bhash = int(b["height"]), b["hash"]
        if bhash in state["matured"] or bhash in state["orphaned"]:
            continue
        canon = rpc_block_hash(args.node_rpc, h)
        # 0.4.2: another block at this height only counts once it is deep: a shallow one can still be reorged back
        if canon is not None and canon != bhash and height - h >= args.confirmations:
            state["orphaned"][bhash] = h
            new_orphan += 1
            print(f"  ORPHANED {b['mode']} block #{h} {bhash[:12]}.. (chain has {canon[:12]}..) - not paid")
            continue
        if height - h < args.confirmations or canon is None:
            waiting += 1
            if canon == bhash and b.get("mode") != "solo":
                uncredited += int(b.get("reward_quanta", 0)) + int(b.get("fees_quanta", 0))
            continue
        state["matured"][bhash] = h
        new_mature += 1

    # 3. Per-address credit from all matured canonical PPLNS blocks.
    credited, solo_mature = {}, 0
    for b in blocks:
        if b["hash"] not in state["matured"]:
            continue
        if b.get("mode") == "solo":
            solo_mature += 1
            continue
        for addr, q in (b.get("credits") or {}).items():
            credited[addr] = credited.get(addr, 0) + int(q)
    # 3b. Ledger corrections (0.4.1): zero-sum moves; one tied to a block counts once that block has matured.
    n_adj = 0
    for a in state["adjustments"]:
        moves = {k: int(v) for k, v in (a.get("moves") or {}).items()}
        if sum(moves.values()) != 0:
            print(f"ADJUSTMENT CHECK: correction {a.get('id')} moves sum to {fmt(sum(moves.values()))}, not 0. "
                  f"payouts HOLD, check by hand")
            return 1
        if a.get("block") and a["block"] not in state["matured"]:
            continue
        for addr, q in moves.items():
            credited[addr] = credited.get(addr, 0) + q
        n_adj += 1
    print(f"payout: {new_mature} newly matured, {new_orphan} newly orphaned, {waiting} waiting; "
          f"totals: {len(state['matured'])} matured ({solo_mature} solo, paid by coinbase), "
          f"{len(state['orphaned'])} orphaned, {n_adj} of {len(state['adjustments'])} ledger corrections counted")

    def owed_map():
        return {a: c - int(state["paid_quanta"].get(a, 0)) for a, c in credited.items()}

    def money(bal, n):
        # payments whose nonce is not used on the chain yet have not left the wallet
        in_flight = sum(p["amount"] + (0 if p.get("fee_in_amount") else p.get("fee", 0))
                        for p in state["payments"] if p["nonce"] >= n)
        return bal - uncredited - in_flight - sum(owed_map().values())

    def hold_exit(msg):
        print(msg)
        save()
        if not args.dry_run:
            write_site(data_dir, blocks, state, credited)
        return 1

    # 4. Money check: against the lower of the last two runs, and never below zero.
    surplus = money(balance, nonce)
    seen = [v for v in (state["solvency"].get("surplus"), state["solvency"].get("prev")) if v is not None]
    last = min(seen) if seen else None

    def short(s):
        return s < 0 or (last is not None and s < last - SURPLUS_DROP)

    if short(surplus):
        time.sleep(3)  # a payment or block landing between two reads looks like a loss: read once more
        balance, nonce = rpc_account(args.node_rpc, pool_addr)
        height = max(height, rpc_height(args.node_rpc))
        reconcile(state, nonce, height, block_hash)
        surplus = money(balance, nonce)
    print(f"money check: pool balance minus owed = {fmt(surplus)} KRSS "
          f"(last run {fmt(last) if last is not None else 'none'})")
    if short(surplus) and not args.rebaseline:
        gap = (last - surplus) if (last is not None and surplus < last) else -surplus
        return hold_exit(f"WALLET SHORT: {fmt(gap)} KRSS missing against the ledger. payouts HOLD (no payments) until "
                         f"checked by hand (chain vs payout-state.json), then run once with --rebaseline")

    # Nonce check: every used nonce must be one of our payment records, each nonce once.
    nonces = [p["nonce"] for p in state["payments"]]
    if len(nonces) != len(set(nonces)):
        dup = sorted({n for n in nonces if nonces.count(n) > 1})
        return hold_exit(f"NONCE CHECK: more than one payment record for nonce {dup[:5]}. payouts HOLD, check by hand")
    known_next = max([n + 1 for n in nonces] + [int(state.get("nonce_ok", 0))])
    if nonce > known_next:
        if not args.rebaseline:
            return hold_exit(f"NONCE CHECK: pool account nonce is {nonce} but our payments only explain {known_next}: "
                             f"a tx we have no record of left the pool wallet. payouts HOLD until checked by hand, then "
                             f"run once with --rebaseline")
        if not args.dry_run:
            state["nonce_ok"] = nonce
    if not args.dry_run:
        state["solvency"] = {"surplus": surplus, "prev": state["solvency"].get("surplus"), "ts": int(time.time()),
                             "tip": height}
    save()

    # 5. Payments not on the chain: re-send them IDENTICAL (nonce order) once missing RESEND_AFTER blocks.
    unapplied = sorted((p for p in state["payments"] if p["nonce"] >= nonce), key=lambda p: p["nonce"])
    rc = 0
    if unapplied:
        if [p["nonce"] for p in unapplied] != list(range(nonce, nonce + len(unapplied))):
            return hold_exit(f"NONCE CHECK: payments waiting on nonces {[p['nonce'] for p in unapplied][:8]} but the "
                             f"pool nonce is {nonce} (gap). payouts HOLD, check by hand")
        first = unapplied[0]
        age = height - missing_since(first)
        if age < RESEND_AFTER:
            print(f"waiting for payment {first.get('txid', '')[:16]}.. to {first['addr'][:18]}.. (nonce {first['nonce']}) "
                  f"to be mined, {age} blocks; re-sent identical after {RESEND_AFTER}; no new payment now")
        for p in unapplied if age >= RESEND_AFTER else []:
            who = f"{fmt(p['amount'])} to {p['addr'][:18]}.. (nonce {p['nonce']}, txid {p.get('txid', '')[:16]}..)"
            if args.dry_run:
                print(f"  RESEND {who} [dry-run]")
                continue
            out, detail = transmit(ctx, p)
            if out in ("mismatch", "badhash"):
                return hold_exit(f"TXID CHECK: {detail}. Nothing re-sent. payouts HOLD for payment {who}: check by hand")
            if out == "refused" and "conflicting nonce" in detail:
                return hold_exit(f"NONCE CHECK: another tx with nonce {p['nonce']} is in the node mempool ({detail}). "
                                 f"payouts HOLD, check by hand")
            if out in ("accepted", "known"):
                p["resends"] = int(p.get("resends", 0)) + 1
                p["resent_height"] = height
                if not p.get("txid"):
                    p["txid"] = payment_txid(args.chain_id, pool_addr, p)
                save()
                print(f"  RESENT {who}: identical tx {'taken' if out == 'accepted' else 'already in the mempool'} "
                      f"(re-send #{p['resends']})")
                if p["resends"] >= STUCK_RESENDS:
                    print(f"STUCK: payment {who} still not on the chain after {p['resends']} identical re-sends "
                          f"({height - int(p.get('height', height))} blocks). payouts HOLD (re-sending each run), check the node")
                    rc = 1
                continue
            if out == "used":
                print(f"  payment {who}: its nonce is already used on the chain, nothing re-sent")
                break
            print(f"  re-send of {who} not done ({out}: {detail}); next run")
            break
        if not args.dry_run:
            write_site(data_dir, blocks, state, credited)
        print("payout: 0 new payments (waiting for the payments above).")
        return rc

    # 6. New payments, one nonce each (nothing is waiting for its nonce here).
    owed = {a: q for a, q in owed_map().items() if q > 0}
    last_paid = {}
    for p in state["payments"]:
        last_paid[p["addr"]] = max(last_paid.get(p["addr"], 0), p["ts"])
    sent, held = 0, 0
    # Longest wait first (never paid, then oldest last payment), bigger balance as the tie-break.
    for addr, quanta in sorted(owed.items(), key=lambda kv: (last_paid.get(kv[0], 0), -kv[1])):
        if addr in keep:
            print(f"  keep  {addr[:18]}..  {fmt(quanta)} KRSS (our own address: stays in the pool wallet)")
            continue
        if quanta < min_quanta or quanta <= args.fee_quanta:
            held += 1
            print(f"  hold  {addr[:18]}..  {fmt(quanta)} KRSS (< min payout, carried over)")
            continue
        print(f"  PAY   {addr[:18]}..  {fmt(quanta - args.fee_quanta)} KRSS (balance {fmt(quanta)} - fee {fmt(args.fee_quanta)})")
        if args.dry_run:
            continue
        if balance - uncredited < quanta:
            print(f"payouts HOLD: pool wallet can spend {fmt(balance - uncredited)} KRSS, the payment to {addr} needs "
                  f"{fmt(quanta)}; check by hand")
            rc = 1
            break
        try:
            n0 = rpc_account(args.node_rpc, pool_addr)[1]
        except Exception as e:
            print(f"        cannot read the pool nonce ({e}); stopping")
            break
        if any(p["nonce"] >= n0 for p in state["payments"]):
            print(f"        a payment record already holds nonce >= {n0}; stopping (next run sorts it out)")
            break
        pay = {"ts": int(time.time()), "addr": addr, "amount": quanta, "fee": args.fee_quanta, "nonce": n0,
               "height": height, "status": "sending", "txid": "", "fee_in_amount": True}
        pay["txid"] = payment_txid(args.chain_id, pool_addr, pay)
        state["payments"].append(pay)
        state["paid_quanta"][addr] = int(state["paid_quanta"].get(addr, 0)) + quanta
        save()   # written down (with its txid) before anything is signed or sent
        out, detail = transmit(ctx, pay)
        if out in ("accepted", "known"):
            pay["status"] = "pending"
            sent += 1
            save()
            print(f"        sent {pay['txid'][:16]}.. (nonce {n0})")
        elif out in ("refused", "signfail", "mismatch", "used"):
            # nothing went out (offline signing failed, or the node said no): undo
            state["payments"].remove(pay)
            state["paid_quanta"][addr] -= quanta
            save()
            if out == "mismatch":
                return hold_exit(f"TXID CHECK: {detail}. Nothing sent. payouts HOLD, check by hand")
            if out == "used":
                return hold_exit(f"NONCE CHECK: nonce {n0} got used by a tx we have no record of ({detail}). "
                                 f"Nothing sent. payouts HOLD, check by hand")
            print(f"        not sent ({out}): {detail}")
            break
        elif out == "badhash":
            save()
            return hold_exit(f"TXID CHECK: {detail}. payouts HOLD for payment to {addr}, check by hand")
        else:
            save()   # stays 'sending': if its nonce stays unused, the identical tx is re-sent later
            print(f"        node did not answer ({detail}); the payment stays recorded and its identical tx is "
                  f"re-sent if it is not on the chain in {RESEND_AFTER} blocks")
            break
        # One payment in flight: wait for the nonce to move before the next send.
        deadline = time.time() + args.confirm_wait_secs
        while pay["status"] in ("sending", "pending") and time.time() < deadline:
            time.sleep(2)
            try:
                b2, n2 = rpc_account(args.node_rpc, pool_addr)
                if n2 > n0:
                    reconcile(state, n2, max(height, rpc_height(args.node_rpc)), block_hash)
                    balance = b2
            except Exception:
                pass
        save()
        if pay["status"] in ("sending", "pending"):
            print("        (not mined yet; next payment on a later run)")
            break

    if not args.dry_run:
        save()
        write_site(data_dir, blocks, state, credited)
    print(f"payout: {sent} payments sent, {held} addresses held below min payout.")
    return rc


if __name__ == "__main__":
    sys.exit(main())
