#!/usr/bin/env python3
"""Unit tests for payout.py 0.4.0 (Korsis): identical re-send of lost payments, never a double payment.
Fake node + fake wallet (account model: one nonce = one tx). Run: python -I test_payout.py"""
import io, json, sys, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import payout  # noqa: E402

Q = payout.QUANTA
POOL = "krss1_1b8afa0562ced674fad66a5a231dbd77a78cca5423756b29fb048138206c78c5"
A = "krss1_" + "a1" * 32
B = "krss1_" + "b2" * 32
FEE = 10_000
CID = payout.CHAIN_ID_MAINNET


def jaddr(a):
    return list(bytes.fromhex(a[6:]))


class FakeChain:
    """Pool account (balance, nonce), tip + block hashes, a mempool keyed by txid, payee balances."""

    def __init__(self, balance, tip=200):
        self.balance, self.nonce, self.tip = balance, 0, tip
        self.hashes = {h: f"main-{h}" for h in range(0, tip + 1)}
        self.hashes[1] = "blk1"    # our pool block
        self.mempool = {}          # txid -> fields
        self.posts = []            # (txid, nonce) of every accepted/duplicate post, in order
        self.received = {}         # payee -> quanta received on chain
        self.applied = []          # (nonce, txid, fields) on the current chain
        self.sign_override = None  # fields to sign instead (wallet bug simulation)
        self.post_raises = False

    # node RPC
    def account(self, _rpc, addr):
        assert addr == POOL
        return self.balance, self.nonce

    def height(self, _rpc):
        return self.tip

    def block_hash(self, _rpc, h):
        return self.hashes.get(h)

    def post(self, _rpc, body):
        if self.post_raises:
            raise TimeoutError("timed out")
        f = payout.signed_fields(json.loads(body))
        txid = payout.transfer_txid(**f)
        if f["nonce"] < self.nonce:
            return 400, {"accepted": False, "error": f"invalid nonce: expected {self.nonce}, got {f['nonce']}"}
        if txid in self.mempool:
            self.posts.append((txid, f["nonce"]))
            return 400, {"accepted": False, "error": "mempool error: duplicate transaction"}
        if any(m["nonce"] == f["nonce"] for m in self.mempool.values()):
            return 400, {"accepted": False, "error": "mempool error: conflicting nonce in mempool"}
        self.mempool[txid] = f
        self.posts.append((txid, f["nonce"]))
        return 200, {"accepted": True, "tx_hash": txid}

    # wallet
    def sign(self, _prefix, _ks, to, amount, fee, nonce):
        f = dict(chain_id=CID, signer=POOL, fee=fee, nonce=nonce, to=to, amount=amount)
        if self.sign_override:
            f.update(self.sign_override)
        return json.dumps({"payload": {"chain_id": f["chain_id"], "signer": jaddr(f["signer"]), "fee": f["fee"],
                                       "nonce": f["nonce"], "kind": {"Transfer": {"recipient": jaddr(f["to"]),
                                                                                  "amount": f["amount"]}}},
                           "witness": {"public_key": None, "signature": {"algorithm": "MlDsa65", "bytes": [1, 2]}}})

    # chain events
    def mine(self, n=1):
        for _ in range(n):
            self.tip += 1
            self.hashes[self.tip] = f"main-{self.tip}"
            while True:
                nxt = [(t, f) for t, f in self.mempool.items() if f["nonce"] == self.nonce]
                if not nxt:
                    break
                t, f = nxt[0]
                del self.mempool[t]
                self.balance -= f["amount"] + f["fee"]
                self.received[f["to"]] = self.received.get(f["to"], 0) + f["amount"]
                self.applied.append((f["nonce"], t, f))
                self.nonce += 1
            # like the Korsis node: later nonces after a gap are dropped
            for t in [t for t, f in self.mempool.items() if f["nonce"] != self.nonce]:
                del self.mempool[t]

    def unapply_last(self, n):
        """Take the last n applied txs off the chain (their block was orphaned) and drop them everywhere."""
        for _ in range(n):
            nonce, t, f = self.applied.pop()
            self.balance += f["amount"] + f["fee"]
            self.received[f["to"]] -= f["amount"]
            self.nonce = nonce
        self.mempool.clear()


class PayoutTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        # one matured PPLNS block: 10 KRSS, A 6, B 4
        blk = {"hash": "blk1", "height": 1, "mode": "pplns", "reward_quanta": 10 * Q, "fees_quanta": 0,
               "credits": {A: 6 * Q, B: 4 * Q}, "ts": 1}
        (self.dir / "blocks.jsonl").write_text(json.dumps(blk) + "\n", encoding="utf-8")
        self.chain = FakeChain(balance=10 * Q)
        c = self.chain
        self.patches = {"rpc_account": c.account, "rpc_height": c.height, "rpc_block_hash": c.block_hash,
                        "post_tx": c.post, "sign_transfer": c.sign}
        self.saved = {k: getattr(payout, k) for k in self.patches}
        for k, v in self.patches.items():
            setattr(payout, k, v)
        self.sleep = payout.time.sleep
        payout.time.sleep = lambda s: None

    def tearDown(self):
        for k, v in self.saved.items():
            setattr(payout, k, v)
        payout.time.sleep = self.sleep
        self.tmp.cleanup()

    def run_payout(self, *extra):
        argv = ["payout.py", "--data-dir", str(self.dir), "--pool-address", POOL, "--keystore", "pool.keystore.json",
                "--confirmations", "100", "--min-payout-krss", "0.1", "--confirm-wait-secs", "0", *extra]
        old, sys.argv = sys.argv, argv
        out = io.StringIO()
        try:
            with redirect_stdout(out):
                rc = payout.main()
        finally:
            sys.argv = old
        return rc, out.getvalue()

    def state(self):
        return json.loads((self.dir / "payout-state.json").read_text(encoding="utf-8"))

    def write_state(self, st):
        (self.dir / "payout-state.json").write_text(json.dumps(st), encoding="utf-8")

    def pay_record(self, addr, quanta, nonce, height, status="pending"):
        p = {"ts": 1000 + nonce, "addr": addr, "amount": quanta, "fee": FEE, "nonce": nonce, "height": height,
             "status": status, "txid": "", "fee_in_amount": True}
        p["txid"] = payout.payment_txid(CID, POOL, p)
        return p

    def pay_all(self):
        """Normal runs until A and B are paid (each run: one send, then a block)."""
        for _ in range(6):
            self.run_payout()
            self.chain.mine()

    # --- tests -----------------------------------------------------------------------------------------------

    def test_txid_matches_live_payment(self):
        # live payment nonce 336 (16 Dec 2026), re-sent by hand with the same txid
        p = {"addr": "krss1_85731e37e942dcab135c620156a93c8f719abc167c386a7b06085f65974a21c3", "amount": 184994092,
             "fee": 10000, "nonce": 336, "fee_in_amount": True}
        self.assertEqual(payout.payment_txid(CID, POOL, p),
                         "6c7d92fa0a3bd0d574afbbd24d9deacdef4a4545591274ffd8fac3ca39a2b04f")

    def test_normal_flow_pays_each_once_and_confirms_at_depth(self):
        self.pay_all()
        st = self.state()
        self.assertEqual(sorted(p["nonce"] for p in st["payments"]), [0, 1])
        self.assertEqual(self.chain.received, {A: 6 * Q - FEE, B: 4 * Q - FEE})
        self.assertTrue(all(p["status"] == "applied" for p in st["payments"]))
        self.chain.mine(payout.CONFIRM_DEPTH)
        rc, out = self.run_payout()
        self.assertEqual(rc, 0, out)
        self.assertTrue(all(p["status"] == "confirmed" for p in self.state()["payments"]))
        self.assertIn("money check: pool balance minus owed = 0.00000000", out)

    def test_orphaned_payment_resend_gives_same_txid(self):
        # nonce 0 to A was in a block that got orphaned; the tx vanished (node never re-adds it)
        p = self.pay_record(A, 6 * Q, 0, height=200)
        self.write_state({"payments": [p], "paid_quanta": {A: 6 * Q}})
        self.chain.mine(5)
        rc, out = self.run_payout()
        self.assertEqual(self.chain.posts, [], "no re-send before RESEND_AFTER blocks")
        self.assertIn("no new payment now", out)
        self.chain.mine(5)
        rc, out = self.run_payout()
        self.assertEqual(self.chain.posts, [(p["txid"], 0)], out)
        st = self.state()
        self.assertEqual(len(st["payments"]), 1)
        self.assertEqual(st["payments"][0]["txid"], p["txid"])
        self.assertEqual(st["paid_quanta"][A], 6 * Q)
        self.chain.mine()
        self.pay_all()  # B gets paid with the next nonce
        self.assertEqual(self.chain.received, {A: 6 * Q - FEE, B: 4 * Q - FEE})
        self.assertEqual(sorted(p["nonce"] for p in self.state()["payments"]), [0, 1])

    def test_nonce_already_used_no_resend(self):
        p = self.pay_record(A, 6 * Q, 0, height=200)
        self.write_state({"payments": [p], "paid_quanta": {A: 6 * Q}})
        # it was mined after all (e.g. by another miner from its mempool)
        self.chain.mempool[p["txid"]] = payout.signed_fields(json.loads(self.chain.sign(None, None, A, 6 * Q - FEE, FEE, 0)))
        self.chain.mine(30)
        self.chain.posts.clear()
        rc, out = self.run_payout()
        st = self.state()
        self.assertNotIn((p["txid"], 0), self.chain.posts, out)
        self.assertEqual(st["payments"][0]["status"], "applied")
        self.assertEqual(self.chain.received[A], 6 * Q - FEE)

    def test_two_pending_in_a_row_resent_in_nonce_order(self):
        pa = self.pay_record(A, 6 * Q, 0, height=200)
        pb = self.pay_record(B, 4 * Q, 1, height=200)
        self.write_state({"payments": [pb, pa], "paid_quanta": {A: 6 * Q, B: 4 * Q}})
        self.chain.mine(12)
        rc, out = self.run_payout()
        self.assertEqual(self.chain.posts, [(pa["txid"], 0), (pb["txid"], 1)], out)
        self.assertEqual(len(self.state()["payments"]), 2)
        self.chain.mine()
        rc, out = self.run_payout()
        self.assertEqual(self.chain.received, {A: 6 * Q - FEE, B: 4 * Q - FEE})
        self.assertEqual(self.chain.nonce, 2)
        self.assertEqual(rc, 0, out)

    def test_reorg_after_confirmed_back_to_pending_no_double_pay(self):
        self.pay_all()
        self.chain.mine(payout.CONFIRM_DEPTH)
        self.run_payout()
        self.assertTrue(all(p["status"] == "confirmed" for p in self.state()["payments"]))
        # deep reorg takes both payments off the chain, txs gone
        self.chain.unapply_last(2)
        self.chain.mine()
        posts_before = len(self.chain.posts)
        rc, out = self.run_payout()
        self.assertIn("REORG", out)
        st = self.state()
        self.assertTrue(all(p["status"] == "pending" for p in st["payments"]), out)
        self.assertEqual(len(st["payments"]), 2, "no new payment for amounts that have a pending one")
        self.assertIn("money check: pool balance minus owed = 0.00000000", out)
        self.assertEqual(len(self.chain.posts), posts_before)
        self.chain.mine(payout.RESEND_AFTER)
        rc, out = self.run_payout()
        txids = {p["nonce"]: p["txid"] for p in st["payments"]}
        self.assertEqual(self.chain.posts[posts_before:], [(txids[0], 0), (txids[1], 1)], out)
        self.chain.mine()
        for _ in range(3):
            self.run_payout()
            self.chain.mine(payout.CONFIRM_DEPTH)
        self.assertEqual(self.chain.received, {A: 6 * Q - FEE, B: 4 * Q - FEE})
        self.assertEqual(len(self.state()["payments"]), 2)
        self.assertTrue(all(p["status"] == "confirmed" for p in self.state()["payments"]))

    def test_reorg_below_applied_recounts_depth(self):
        self.pay_all()
        st = self.state()
        h = st["payments"][0]["applied_height"]
        self.chain.hashes[h] = "side-x"   # chain changed there, but the payment is still on it (nonce passed)
        self.chain.mine(payout.CONFIRM_DEPTH)
        rc, out = self.run_payout()
        p0 = [p for p in self.state()["payments"] if p["nonce"] == 0][0]
        self.assertEqual(p0["status"], "applied", out)
        self.assertIn("depth counted again", out)

    def test_money_mismatch_stops(self):
        p = self.pay_record(A, 6 * Q, 0, height=200)
        self.write_state({"payments": [p], "paid_quanta": {A: 6 * Q}})
        self.run_payout()                    # baseline 0
        self.chain.balance -= 1              # one quanta missing
        self.chain.mine(20)
        rc, out = self.run_payout()
        self.assertEqual(rc, 1)
        self.assertIn("WALLET SHORT", out)
        self.assertIn("payouts HOLD", out)
        self.assertEqual(self.chain.posts, [], "nothing sent, not even a due re-send")

    def test_money_negative_on_first_run_stops(self):
        self.chain.balance = 10 * Q - 5
        rc, out = self.run_payout()
        self.assertEqual(rc, 1)
        self.assertIn("WALLET SHORT", out)
        self.assertEqual(self.chain.posts, [])

    def test_txid_mismatch_stops_resend(self):
        p = self.pay_record(A, 6 * Q, 0, height=200)
        p["txid"] = "00" * 32
        self.write_state({"payments": [p], "paid_quanta": {A: 6 * Q}})
        self.chain.mine(20)
        rc, out = self.run_payout()
        self.assertEqual(rc, 1)
        self.assertIn("TXID CHECK", out)
        self.assertIn("payouts HOLD", out)
        self.assertEqual(self.chain.posts, [])

    def test_wallet_signs_other_nonce_stops(self):
        p = self.pay_record(A, 6 * Q, 0, height=200)
        self.write_state({"payments": [p], "paid_quanta": {A: 6 * Q}})
        self.chain.mine(20)
        self.chain.sign_override = {"nonce": 1}
        rc, out = self.run_payout()
        self.assertEqual(rc, 1)
        self.assertIn("TXID CHECK", out)
        self.assertEqual(self.chain.posts, [])

    def test_no_answer_keeps_record_and_resends_identical(self):
        self.chain.post_raises = True
        rc, out = self.run_payout()
        st = self.state()
        self.assertEqual(len(st["payments"]), 1)
        p = st["payments"][0]
        self.assertEqual(p["status"], "sending")
        self.assertEqual(st["paid_quanta"][p["addr"]], p["amount"])
        self.chain.post_raises = False
        self.chain.mine(3)
        self.run_payout()
        self.assertEqual(self.chain.posts, [], "not re-sent early, no new payment")
        self.assertEqual(len(self.state()["payments"]), 1)
        self.chain.mine(10)
        self.run_payout()
        self.assertEqual(self.chain.posts, [(p["txid"], p["nonce"])])
        self.assertEqual(len(self.state()["payments"]), 1)

    def test_refused_new_payment_is_undone(self):
        payout.post_tx = lambda _r, _b: (400, {"accepted": False, "error": "insufficient balance"})
        rc, out = self.run_payout()
        st = self.state()
        self.assertEqual(st["payments"], [], out)
        self.assertFalse(any(st["paid_quanta"].values()))

    def test_unknown_spend_nonce_gap_stops(self):
        self.chain.nonce = 1   # a tx we have no record of (balance unchanged: only the nonce shows it)
        rc, out = self.run_payout()
        self.assertEqual(rc, 1)
        self.assertIn("NONCE CHECK", out)
        self.assertEqual(self.chain.posts, [])

    def test_stuck_after_resends_flags_hold(self):
        p = self.pay_record(A, 6 * Q, 0, height=200)
        self.write_state({"payments": [p], "paid_quanta": {A: 6 * Q}})
        out = ""
        for _ in range(payout.STUCK_RESENDS):
            self.chain.mempool.clear()   # keeps vanishing
            self.chain.mine(payout.RESEND_AFTER)
            rc, out = self.run_payout()
        self.assertIn("STUCK", out)
        self.assertIn("payouts HOLD", out)
        self.assertEqual({t for t, _ in self.chain.posts}, {p["txid"]})
        self.assertEqual(len(self.state()["payments"]), 1)

    # --- 0.4.1 ledger corrections ------------------------------------------------------------------------------

    def test_correction_moves_credit_money_check_unchanged(self):
        self.write_state({"adjustments": [{"id": "t1", "ts": 1, "note": "test", "moves": {B: -Q, A: Q}}]})
        self.pay_all()
        self.chain.mine(payout.CONFIRM_DEPTH)
        rc, out = self.run_payout()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.chain.received, {A: 7 * Q - FEE, B: 3 * Q - FEE})
        self.assertIn("money check: pool balance minus owed = 0.00000000", out)
        self.assertIn("1 of 1 ledger corrections counted", out)
        site = json.loads((self.dir / "payouts.json").read_text(encoding="utf-8"))
        self.assertEqual(site["adjustments"][0]["applied"], True)
        self.assertEqual(site["paid"], {A: 7 * Q, B: 3 * Q})

    def test_block_correction_counts_only_after_maturity_never_if_orphaned(self):
        for orphan in (False, True):
            with self.subTest(orphan=orphan):
                self.tearDown()
                self.setUp()
                c = self.chain
                blk2 = {"hash": "blk2", "height": 150, "mode": "pplns", "reward_quanta": 5 * Q, "fees_quanta": 0,
                        "credits": {A: 3 * Q, B: 2 * Q}, "ts": 2}
                with open(self.dir / "blocks.jsonl", "a", encoding="utf-8") as f:
                    f.write(json.dumps(blk2) + "\n")
                c.hashes[150] = "blk2"
                c.balance += 5 * Q
                self.write_state({"adjustments": [{"id": "t2", "ts": 1, "note": "pending block split",
                                                   "block": "blk2", "moves": {B: -Q, A: Q}}]})
                self.pay_all()   # only blk1 is matured: the correction does not count yet
                self.assertEqual(c.received, {A: 6 * Q - FEE, B: 4 * Q - FEE})
                self.assertIn("0 of 1 ledger corrections counted", self.run_payout()[1])
                if orphan:
                    c.hashes[150] = "other"
                    c.balance -= 5 * Q   # its reward never reached the wallet
                c.mine(100)
                self.pay_all()
                self.chain.mine(payout.CONFIRM_DEPTH)
                rc, out = self.run_payout()
                self.assertEqual(rc, 0, out)
                self.assertIn("money check: pool balance minus owed = 0.00000000", out)
                if orphan:
                    self.assertIn("0 of 1 ledger corrections counted", out)
                    self.assertEqual(c.received, {A: 6 * Q - FEE, B: 4 * Q - FEE})
                else:
                    self.assertIn("1 of 1 ledger corrections counted", out)
                    self.assertEqual(c.received, {A: 6 * Q - FEE + 4 * Q - FEE, B: 4 * Q - FEE + Q - FEE})

    def test_block_is_orphaned_only_when_deep(self):
        c = self.chain
        c.tip = 50
        c.hashes[1], c.balance = "someone-else", 0       # not on the chain: its reward isn't in the wallet either
        self.assertEqual(self.run_payout()[0], 0)
        self.assertEqual(self.state()["orphaned"], {})
        c.hashes[1], c.balance = "blk1", 10 * Q          # reorged back before it was deep
        rc, out = self.run_payout()
        self.assertEqual((rc, self.state()["orphaned"]), (0, {}), out)
        c.hashes[1], c.balance, c.tip = "someone-else", 0, 200
        self.run_payout()
        self.assertEqual(self.state()["orphaned"], {"blk1": 1})
        self.assertEqual(c.posts, [])

    def test_correction_not_zero_sum_holds(self):
        self.write_state({"adjustments": [{"id": "bad", "ts": 1, "moves": {A: Q}}]})
        rc, out = self.run_payout()
        self.assertEqual(rc, 1)
        self.assertIn("ADJUSTMENT CHECK", out)
        self.assertIn("payouts HOLD", out)
        self.assertEqual(self.chain.posts, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
