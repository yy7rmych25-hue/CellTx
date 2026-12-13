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


if __name__ == "__main__":
    unittest.main()
