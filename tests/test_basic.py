import unittest

from celltx.cluster import LocalCluster
from celltx.tx import UNIT
from celltx.wallet import Wallet


class TestBasicFlow(unittest.TestCase):
    def test_send_receive_and_rewards(self):
        alice, bob = Wallet(), Wallet()
        c = LocalCluster(5, genesis_extra={alice.address: 1000 * UNIT})
        n0 = c.nodes[0]
        s = alice.send(bob.address, 250 * UNIT, n0.ledger.epoch)
        n0.submit(s)
        c.run(); c.epoch()
        r = bob.receive(s, n0.ledger.epoch)
        c.nodes[3].submit(r)
        c.run(); c.epoch()
        c.epoch()  # one more epoch so the first certificate pays rewards
        for n in c.nodes:
            L = n.ledger
            self.assertEqual(L.cells[bob.address].balance, 250 * UNIT - 1000)
            self.assertEqual(L.cells[alice.address].balance, 750 * UNIT - 1000)
        roots = {n.ledger.state_root() for n in c.nodes}
        self.assertEqual(len(roots), 1, "all nodes must agree on the state")
        self.assertTrue(any(n.ledger.cells.get(k.address) for k in c.keys for n in c.nodes),
                        "nodes earned rewards")

    def test_rotate_key_through_consensus(self):
        from celltx.crypto import KeyPair
        alice, bob = Wallet(), Wallet()
        c = LocalCluster(4, genesis_extra={alice.address: 1000 * UNIT})
        n0 = c.nodes[0]
        old_kp, new_kp = alice.kp, KeyPair()
        n0.submit(alice.rotate(new_kp, n0.ledger.epoch))
        c.run(); c.epoch()
        s = alice.send(bob.address, 10 * UNIT, n0.ledger.epoch)   # signed by the new key
        n0.submit(s)
        c.run(); c.epoch()
        for n in c.nodes:
            self.assertEqual(n.ledger.cells[alice.address].balance, 990 * UNIT - 2000)
            self.assertFalse(n.ledger.owns(alice.address, old_kp.pubkey))
        self.assertEqual(len({n.ledger.state_root() for n in c.nodes}), 1)

    def test_fee_split_thirds_and_supply_adds_up(self):
        alice, bob = Wallet(fee=3000), Wallet()
        c = LocalCluster(4, genesis_extra={alice.address: 1000 * UNIT})
        n0 = c.nodes[0]
        n0.submit(alice.send(bob.address, 5 * UNIT, n0.ledger.epoch))
        c.run(); c.epoch()
        L = n0.ledger
        self.assertEqual(L.burned, 1000)
        c.epoch(); c.epoch()
        for n in c.nodes:
            L = n.ledger
            held = sum(x.balance + x.locked for x in L.cells.values())
            held += sum(a for _, a in L.pending_sends.values()) + L.interest_pool + L.node_fee_pool
            self.assertEqual(held, L.supply, "every coin is accounted for")
        self.assertEqual(len({n.ledger.state_root() for n in c.nodes}), 1)


if __name__ == "__main__":
    unittest.main()
