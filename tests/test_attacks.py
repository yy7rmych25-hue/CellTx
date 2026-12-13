"""The step 3.1 attack tests from the security doc. Each must be rejected or punished."""
import unittest
from dataclasses import replace

from celltx.cluster import LocalCluster
from celltx.consensus import Params, Validator, split_rewards
from celltx.crypto import KeyPair
from celltx.ledger import TxError
from celltx.tx import UNIT, pad_addr
from celltx.wallet import Wallet


def setup(n=5, behaviours=None, **kw):
    alice, bob, carol = Wallet(), Wallet(), Wallet()
    c = LocalCluster(n, behaviours, genesis_extra={alice.address: 1000 * UNIT}, **kw)
    return c, alice, bob, carol


class TestForgery(unittest.TestCase):
    def test_bit_flip_wrong_key_and_single_signature_are_rejected(self):
        c, alice, bob, _ = setup()
        L = c.nodes[0].ledger
        good = alice.send(bob.address, 10 * UNIT, 0)
        L.copy().check(good)  # the honest tx passes
        cases = {
            "bit flip in amount": replace(good, amount=good.amount + 1),
            "bit flip in signature": replace(good, sig=bytes([good.sig[0] ^ 1]) + good.sig[1:]),
            "only Ed25519 valid (ML-DSA zeroed)": replace(good, sig=good.sig[:64] + bytes(2420)),
            "only ML-DSA valid (Ed25519 zeroed)": replace(good, sig=bytes(64) + good.sig[64:]),
        }
        mallory = KeyPair()
        cases["signed by another key"] = replace(good, pubkey=b"", sig=b"").signed(mallory)
        for name, tx in cases.items():
            with self.subTest(name):
                with self.assertRaises(TxError):
                    L.copy().check(tx)
                self.assertFalse(c.nodes[1].submit(tx, gossip=False))


class TestDoubleSpend(unittest.TestCase):
    def test_two_spends_of_same_nonce_finalize_once_and_freeze_cell(self):
        c, alice, bob, carol = setup()
        a = alice.send(bob.address, 900 * UNIT, 0)
        alice.nonce, alice.head = 0, bytes(32)          # rewind to forge a competing spend
        b = alice.send(carol.address, 900 * UNIT, 0)
        c.nodes[0].submit(a, gossip=False)              # different nodes see different spends first
        c.nodes[4].submit(b, gossip=False)
        c.nodes[0].broadcast({"type": "TX", "tx": a.to_dict()})
        c.nodes[4].broadcast({"type": "TX", "tx": b.to_dict()})
        c.run()
        for _ in range(3):
            c.epoch(timeouts=2)
        roots = {n.ledger.state_root() for n in c.nodes}
        self.assertEqual(len(roots), 1)
        L = c.nodes[0].ledger
        self.assertEqual(sum(1 for h in L.pending_sends if h in (a.hash, b.hash)), 1,
                         "exactly one of the two spends is final")
        self.assertGreaterEqual(L.cells[alice.address].frozen_until, L.epoch, "cheating cell is frozen")


class TestReplay(unittest.TestCase):
    def test_old_tx_and_other_network_tx_are_rejected(self):
        c, alice, bob, _ = setup()
        tx = alice.send(bob.address, 5 * UNIT, 0)
        c.nodes[0].submit(tx); c.run(); c.epoch()
        L = c.nodes[0].ledger
        with self.assertRaises(TxError) as e:
            L.copy().check(tx)
        self.assertEqual(e.exception.code, "bad_nonce")
        other = Wallet(alice.kp, chain_id=9999)
        other.sync(L)
        foreign = other.send(bob.address, 5 * UNIT, L.epoch)
        with self.assertRaises(TxError) as e:
            L.copy().check(foreign)
        self.assertEqual(e.exception.code, "wrong_chain")
        self.assertFalse(c.nodes[2].submit(foreign, gossip=False))

    def test_expired_tx_is_rejected(self):
        c, alice, bob, _ = setup()
        tx = alice._make(1, pad_addr(bob.address), UNIT, epoch=0, ttl=0)
        for _ in range(2):
            c.epoch()
        with self.assertRaises(TxError) as e:
            c.nodes[0].ledger.copy().check(tx)
        self.assertEqual(e.exception.code, "expired")


class TestEquivocation(unittest.TestCase):
    def test_conflicting_votes_lead_to_slashing(self):
        c, *_ = setup(behaviours={2: "equivocate"})
        cheater = c.nodes[2].id
        before = c.nodes[0].validators[cheater].stake
        for _ in range(4):
            c.epoch(timeouts=2)
        for n in c.honest():
            # cut by 10% for every epoch it was caught (it keeps cheating, so possibly more than once)
            self.assertLessEqual(n.validators[cheater].stake, before - int(before * 0.10))
        self.assertEqual(len({n.validators[cheater].stake for n in c.honest()}), 1, "all agree")


class TestMaliciousMinority(unittest.TestCase):
    def test_bad_leader_with_accomplices_cannot_finalize_forged_tx(self):
        # 2 of 5 are malicious (40%, more than 1/3): leader injects a forged tx, accomplice votes yes
        c, alice, bob, _ = setup(behaviours={0: "bad_leader", 1: "yes_man"})
        forged = replace(alice.send(bob.address, 999 * UNIT, 0), amount=1000 * UNIT - 1000)
        c.nodes[0].inject = [forged]
        start = c.honest()[0].ledger.epoch
        for _ in range(3):
            c.epoch(timeouts=4)
        for n in c.nodes:
            self.assertNotIn(forged.hash, n.ledger.pending_sends, "forged tx never becomes final")
        self.assertTrue(all(n.ledger.cells[alice.address].balance == 1000 * UNIT for n in c.honest()))
        # honest nodes keep going with honest leaders after timeouts
        self.assertGreater(c.honest()[0].ledger.epoch, start)

    def test_more_than_one_third_silent_stops_progress_but_never_breaks_state(self):
        c, *_ = setup(behaviours={0: "silent", 1: "silent"})
        roots = {n.ledger.state_root() for n in c.honest()}
        c.epoch(timeouts=5)
        self.assertEqual({n.ledger.epoch for n in c.honest()}, {0}, "no finality without >2/3")
        self.assertEqual({n.ledger.state_root() for n in c.honest()}, roots)


class TestRewardCap(unittest.TestCase):
    def test_no_node_gets_more_than_three_times_average(self):
        p = Params(diversity_weight=50.0)   # exaggerate the bonus so the cap must bite
        vs = [Validator(KeyPair().address, b"", 1, "dc") for _ in range(9)] + \
             [Validator(KeyPair().address, b"", 1, "rare-isp")]
        paid, leftover = split_rewards(1_000_000, vs, p, vs)
        self.assertLessEqual(max(paid.values()), 3 * 1_000_000 // 10)
        self.assertEqual(sum(paid.values()) + leftover, 1_000_000)

    def test_diversity_bonus_favours_less_crowded_networks(self):
        vs = [Validator(KeyPair().address, b"", 1, "dc") for _ in range(4)] + \
             [Validator(KeyPair().address, b"", 1, "home-isp")]
        paid, _ = split_rewards(1_000_000, vs, Params(), vs)
        self.assertGreater(paid[vs[-1].node_id], paid[vs[0].node_id])


if __name__ == "__main__":
    unittest.main()
