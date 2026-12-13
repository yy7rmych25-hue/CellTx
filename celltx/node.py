"""A CellTx node. Transport-agnostic: give it a `broadcast(msg)` function and feed it
messages with `handle(msg)`. `net.py` wires it to TCP; `cluster.py` wires it in memory."""
import json
import os
import time

from .consensus import (Params, Validator, issuance_per_epoch, proposal_hash, select_committee,
                        split_rewards, threshold, vote_msg)
from .crypto import H, KeyPair, address_of, verify
from .ledger import FREEZE_EPOCHS, Ledger, TxError
from .tx import Tx

BEHAVIOURS = {"honest", "silent", "equivocate", "bad_leader", "yes_man"}


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class Node:
    def __init__(self, kp: KeyPair, genesis: dict, validators: list, params: Params = None,
                 behaviour: str = "honest", broadcast=None, name: str = ""):
        assert behaviour in BEHAVIOURS
        self.kp, self.id, self.name = kp, kp.address, name or kp.address.hex()[:6]
        self.p = params or Params()
        self.ledger = Ledger(self.p.chain_id, genesis, self.p.min_fee)
        self.validators = {v.node_id: Validator(**vars(v)) for v in validators}
        self.scores: dict = {}
        self.behaviour = behaviour
        self.broadcast = broadcast or (lambda m: None)
        self.inject: list = []               # bad_leader: txs to slip into its proposal unchecked
        self.mempool: dict[bytes, Tx] = {}
        self.slots: dict = {}                # (cell, nonce) -> first tx seen (kept after finality)
        self.ds_evidence: dict = {}          # cell -> (tx_a, tx_b) double-spend proof
        self.conflicts_seen: set = set()
        self.slash_evidence: dict = {}       # voter -> conflicting votes proof
        self.round = 0
        self.proposals: dict = {}
        self.votes: dict = {}
        self.seen_votes: dict = {}
        self.proposed: set = set()
        self.last_cert: list = []
        self.prev_committee: list = []
        self.events: list = []
        self.printer = None                  # set to print to print events live
        self.send_to = None                  # transport hook: send_to(address_hex, msg)
        self.history: list = []              # finalized (proposal, votes), for nodes that fall behind
        self.replaying = False
        self._last_sync_req = 0.0
        self.first_seen: dict = {}           # tx hash -> time first seen (for finality latency)
        self.latencies: list = []            # seconds from first seen to final
        self.epoch_times: list = []          # wall-clock time of each finalized epoch
        self._store = None                   # open file: one JSON line per finalized epoch

    # ---- helpers -------------------------------------------------------------
    def log(self, *a):
        line = " ".join(str(x) for x in a)
        self.events.append(line)
        if self.printer:
            self.printer(f"[{self.name}] {line}")

    def committee(self) -> list:
        return select_committee(self.ledger.state_root(), list(self.validators.values()),
                                self.p, self.ledger.supply, self.scores)

    def leader(self) -> Validator:
        c = self.committee()
        return c[self.round % len(c)]

    # ---- transactions ---------------------------------------------------------
    def submit(self, tx: Tx, gossip: bool = True) -> bool:
        """Light checks, double-spend detection, then gossip. Full checks happen in proposals."""
        if tx.hash in self.mempool:
            return False
        if tx.chain_id != self.p.chain_id or not self.ledger.owns(tx.cell, tx.pubkey) \
                or not verify(tx.pubkey, tx.hash, tx.sig):
            self.log("reject tx", tx.hash.hex()[:8], "bad chain/owner/signature")
            return False
        slot = (tx.cell, tx.nonce)
        first = self.slots.get(slot)
        if first is not None and first.hash != tx.hash:
            # two different signed txs for the same cell and nonce = double spend attempt,
            # even if the first one is already final
            if tx.hash not in self.conflicts_seen:
                self.conflicts_seen.add(tx.hash)
                self.ds_evidence.setdefault(tx.cell, (first, tx))
                self.log("double spend detected on cell", tx.cell.hex()[:8])
                if gossip:   # pass the conflicting tx on so every node can see the proof
                    self.broadcast({"type": "TX", "tx": tx.to_dict()})
            return False
        self.slots[slot] = tx
        self.mempool[tx.hash] = tx
        self.first_seen.setdefault(tx.hash, time.monotonic())
        if gossip:
            self.broadcast({"type": "TX", "tx": tx.to_dict()})
        return True

    # ---- message entry point ----------------------------------------------------
    def handle(self, m: dict) -> None:
        t = m.get("type")
        if t == "TX":
            self.submit(Tx.from_dict(m["tx"]))
        elif t == "PROPOSAL":
            self._maybe_sync(m["epoch"], m["leader"])
            self.on_proposal(m)
        elif t == "VOTE":
            self._maybe_sync(m["epoch"], m["voter"])
            self.on_vote(m)
        elif t == "SYNC_REQ":
            if self.send_to:
                start = m["from"]
                self.send_to(m["who"], {"type": "SYNC", "items": self.history[start:start + 50]})
        elif t == "SYNC":
            self.on_sync(m["items"])

    # ---- saving to disk ----------------------------------------------------------------
    def open_store(self, path: str) -> int:
        """Replay finalized epochs saved at `path`, then append every new one there.

        Saved epochs are re-checked exactly like a sync from a peer, so a damaged or
        edited file cannot put a wrong balance into the ledger: the replay just stops."""
        items = []
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    try:
                        items.append(json.loads(line))
                    except ValueError:
                        break                # a half-written last line after a crash
        before = self.ledger.epoch
        if items:
            self.on_sync(items)
        loaded = self.ledger.epoch - before
        if loaded < len(items):
            self.log("store: kept", loaded, "of", len(items), "saved epochs; rewriting file")
        # rewrite with exactly the epochs that replayed, so the file and memory agree
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            for it in self.history:
                f.write(json.dumps(it, separators=(",", ":")) + "\n")
        os.replace(tmp, path)
        self._store = open(path, "a", encoding="utf-8")
        return loaded

    def _save(self, item: dict) -> None:
        if self._store:
            self._store.write(json.dumps(item, separators=(",", ":")) + "\n")
            self._store.flush()
            os.fsync(self._store.fileno())

    # ---- catching up after a restart or a late start ------------------------------------
    def _maybe_sync(self, epoch: int, peer_hex: str) -> None:
        if epoch > self.ledger.epoch and self.send_to and time.monotonic() - self._last_sync_req > 2:
            self._last_sync_req = time.monotonic()
            self.log("behind at epoch", self.ledger.epoch, "- asking", peer_hex[:8], "for epochs up to", epoch)
            self.send_to(peer_hex, {"type": "SYNC_REQ", "from": self.ledger.epoch, "who": self.id.hex()})

    def on_sync(self, items: list) -> None:
        """Replay finalized epochs: every proposal and vote is checked exactly as if live."""
        self.replaying = True
        try:
            for it in items:
                if it["proposal"]["epoch"] != self.ledger.epoch:
                    continue
                self.on_proposal(it["proposal"])
                for v in it["votes"]:
                    self.on_vote(v)
        finally:
            self.replaying = False
        if items:
            self.log("caught up to epoch", self.ledger.epoch)

    # ---- leader ------------------------------------------------------------------
    def tick(self) -> None:
        """Call regularly. The current leader proposes once per (epoch, round)."""
        key = (self.ledger.epoch, self.round)
        if self.behaviour == "silent" or key in self.proposed or self.leader().node_id != self.id:
            return
        self.proposed.add(key)
        self.propose()

    def timeout(self) -> None:
        """Call when an epoch takes too long: the next committee member becomes leader."""
        self.round += 1

    def propose(self) -> None:
        work, txs = self.ledger.copy(), []
        for tx in list(self.mempool.values()):
            try:
                work.apply(tx)
                txs.append(tx)
            except TxError:
                pass
        if self.behaviour == "bad_leader":
            txs += self.inject
        evidence = self._evidence()
        ph = proposal_hash(self.ledger.epoch, self.round, self.ledger.state_root(),
                           [t.hash for t in txs], _canon(evidence))
        m = {"type": "PROPOSAL", "epoch": self.ledger.epoch, "round": self.round,
             "leader": self.id.hex(), "txs": [t.to_dict() for t in txs], "evidence": evidence,
             "phash": ph.hex(), "sig": self.kp.sign(ph).hex()}
        self.log("propose epoch", self.ledger.epoch, "round", self.round, "txs", len(txs))
        self.broadcast(m)
        self.on_proposal(m)

    def _evidence(self) -> dict:
        return {"double_spends": [[a.to_dict(), b.to_dict()] for a, b in self.ds_evidence.values()],
                "slashes": list(self.slash_evidence.values()),
                "cert": {"epoch": self.ledger.epoch - 1, "votes": self.last_cert}}

    # ---- validators ----------------------------------------------------------------
    def on_proposal(self, m: dict) -> None:
        if m["epoch"] != self.ledger.epoch:
            return
        comm = self.committee()
        leader = comm[m["round"] % len(comm)]
        ph = bytes.fromhex(m["phash"])
        txs = [Tx.from_dict(d) for d in m["txs"]]
        ok, why = True, ""
        if leader.node_id.hex() != m["leader"] or not verify(leader.pubkey, ph, bytes.fromhex(m["sig"])):
            ok, why = False, "wrong leader or bad leader signature"
        elif ph != proposal_hash(m["epoch"], m["round"], self.ledger.state_root(),
                                 [t.hash for t in txs], _canon(m["evidence"])):
            ok, why = False, "proposal hash mismatch"
        else:
            try:
                work = self.ledger.copy()
                for tx in txs:
                    work.apply(tx)
                self._check_evidence(m["evidence"])
            except (TxError, ValueError) as e:
                ok, why = False, str(e)
        if not ok and self.behaviour != "yes_man":
            self.log("reject proposal epoch", m["epoch"], "round", m["round"], "-", why)
            return
        self.proposals[(m["epoch"], m["round"], ph)] = m
        if any(v.node_id == self.id for v in comm) and self.behaviour != "silent" and not self.replaying:
            self._vote(m["epoch"], m["round"], ph)
        self._try_finalize(m["epoch"], m["round"], ph)

    def _check_evidence(self, ev: dict) -> None:
        for a, b in ev["double_spends"]:
            ta, tb = Tx.from_dict(a), Tx.from_dict(b)
            if not ((ta.cell, ta.nonce) == (tb.cell, tb.nonce) and ta.hash != tb.hash
                    and verify(ta.pubkey, ta.hash, ta.sig) and verify(tb.pubkey, tb.hash, tb.sig)):
                raise ValueError("invalid double-spend evidence")
        for s in ev["slashes"]:
            v = self.validators.get(bytes.fromhex(s["voter"]))
            if v is None or s["phash_a"] == s["phash_b"] or not all(
                    verify(v.pubkey, vote_msg(s["epoch"], s["round"], bytes.fromhex(s[f"phash_{k}"])),
                           bytes.fromhex(s[f"sig_{k}"])) for k in "ab"):
                raise ValueError("invalid slashing evidence")
        cert = ev["cert"]
        if cert["epoch"] >= 0:
            if not self._valid_cert(cert["votes"]):
                raise ValueError("invalid certificate for previous epoch")

    def _valid_cert(self, votes: list) -> bool:
        ids = {v.node_id for v in self.prev_committee}
        good = {bytes.fromhex(v["voter"]) for v in votes
                if bytes.fromhex(v["voter"]) in ids and verify(
                    self.validators[bytes.fromhex(v["voter"])].pubkey,
                    vote_msg(v["epoch"], v["round"], bytes.fromhex(v["phash"])), bytes.fromhex(v["sig"]))}
        return len(good) >= threshold(len(self.prev_committee))

    def _vote(self, epoch: int, rnd: int, ph: bytes) -> None:
        if (epoch, rnd, self.id) in self.seen_votes:
            return
        self._send_vote(epoch, rnd, ph)
        if self.behaviour == "equivocate":
            self._send_vote(epoch, rnd, H(b"other", ph))   # a second, conflicting vote

    def _send_vote(self, epoch, rnd, ph):
        m = {"type": "VOTE", "epoch": epoch, "round": rnd, "phash": ph.hex(),
             "voter": self.id.hex(), "sig": self.kp.sign(vote_msg(epoch, rnd, ph)).hex()}
        self.broadcast(m)
        self.on_vote(m)

    def on_vote(self, m: dict) -> None:
        if m["epoch"] != self.ledger.epoch:
            return
        voter = bytes.fromhex(m["voter"])
        ph = bytes.fromhex(m["phash"])
        if voter not in {v.node_id for v in self.committee()}:
            return
        if not verify(self.validators[voter].pubkey, vote_msg(m["epoch"], m["round"], ph),
                      bytes.fromhex(m["sig"])):
            return
        key = (m["epoch"], m["round"], voter)
        prior = self.seen_votes.get(key)
        if prior and prior[0] != ph:
            self.slash_evidence[m["voter"]] = {
                "voter": m["voter"], "epoch": m["epoch"], "round": m["round"],
                "phash_a": prior[0].hex(), "sig_a": prior[1], "phash_b": m["phash"], "sig_b": m["sig"]}
            self.log("equivocation by", m["voter"][:8])
            return
        self.seen_votes[key] = (ph, m["sig"])
        self.votes.setdefault((m["epoch"], m["round"], ph), {})[voter] = m
        self._try_finalize(m["epoch"], m["round"], ph)

    def _try_finalize(self, epoch, rnd, ph) -> None:
        prop = self.proposals.get((epoch, rnd, ph))
        votes = self.votes.get((epoch, rnd, ph), {})
        comm = self.committee()
        honest_votes = {k: v for k, v in votes.items() if k.hex() not in self.slash_evidence}
        if prop and epoch == self.ledger.epoch and len(honest_votes) >= threshold(len(comm)):
            self._finalize(prop, list(honest_votes.values()), comm)

    # ---- finality --------------------------------------------------------------------
    def _finalize(self, prop: dict, votes: list, comm: list) -> None:
        L = self.ledger
        for d in prop["txs"]:
            L.apply(Tx.from_dict(d))
        ev = prop["evidence"]
        for a, _ in ev["double_spends"]:
            cell = bytes.fromhex(a["cell"])
            L.freeze(cell, L.epoch + FREEZE_EPOCHS)
            self.ds_evidence.pop(cell, None)
        for s in ev["slashes"]:
            v = self.validators[bytes.fromhex(s["voter"])]
            lost = int(v.stake * self.p.slash_share)
            v.stake -= lost
            self.slash_evidence.pop(s["voter"], None)
            self.log("slashed", s["voter"][:8], "lost", lost)
        self._pay_rewards(ev["cert"])
        # contribution score from the certificate in the proposal (same on every node):
        # members of the previous committee earn score when their vote made it into the cert
        voters = {bytes.fromhex(v["voter"]) for v in ev["cert"]["votes"]}
        for v in self.prev_committee:
            s = self.scores.get(v.node_id, 0.0)
            self.scores[v.node_id] = 0.9 * s + 0.1 * (1.0 if v.node_id in voters else 0.0)
        now = time.monotonic()
        for d in prop["txs"]:
            h = Tx.from_dict(d).hash
            self.mempool.pop(h, None)
            if h in self.first_seen:
                self.latencies.append(now - self.first_seen.pop(h))
        self.epoch_times.append(now)
        item = {"proposal": prop, "votes": sorted(votes, key=lambda v: v["voter"])}
        self.history.append(item)
        self._save(item)
        L.epoch += 1
        self.last_cert = sorted(votes, key=lambda v: v["voter"])
        self.prev_committee = comm
        self.round = 0
        # drop txs that can no longer be valid
        for h, tx in list(self.mempool.items()):
            done = tx.cell in L.cells and tx.nonce <= L.cells[tx.cell].nonce
            if tx.expiry < L.epoch or done:
                self.mempool.pop(h, None)
        self.log("finalized epoch", L.epoch - 1, "txs", len(prop["txs"]), "root", L.state_root().hex()[:10])

    def _pay_rewards(self, cert: dict) -> None:
        L = self.ledger
        if cert["epoch"] < 0:
            return
        minted = issuance_per_epoch(self.p, cert["epoch"], L.supply)
        fees = L.node_fee_pool                  # existing coins, already counted in supply
        L.node_fee_pool = 0
        minted_nodes = int(minted * self.p.node_share)
        pool = minted_nodes + fees
        members = [self.validators[bytes.fromhex(v["voter"])] for v in cert["votes"]]
        paid, leftover = split_rewards(pool, members, self.p, list(self.validators.values()))
        for nid, amt in paid.items():
            L.mint(nid, amt)
        # L.mint() above added what nodes were paid to supply; only `minted` is new money
        L.supply += minted - sum(paid.values())
        L.interest_pool += minted - minted_nodes + leftover
        self._pay_interest()

    def _pay_interest(self) -> None:
        L = self.ledger
        total_locked = sum(c.locked for c in L.cells.values())
        if total_locked == 0 or L.interest_pool == 0:
            return
        pool, paid = L.interest_pool, 0
        for c in L.cells.values():
            if c.locked:
                amt = pool * c.locked // total_locked
                c.balance += amt
                paid += amt
        L.interest_pool -= paid
