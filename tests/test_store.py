"""Saving finalized epochs to disk and restoring them after a restart."""
import json
import os
import tempfile
import unittest

from celltx.cluster import LocalCluster
from celltx.node import Node
from celltx.tx import UNIT
from celltx.wallet import Wallet


def fresh_copy(c: LocalCluster, i: int) -> Node:
    """A new Node with the same key and starting state as node i (a restart)."""
    old = c.nodes[i]
    return Node(old.kp, c.genesis, list(old.validators.values()), c.p, name="restarted")


class TestStore(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "n0.jsonl")
        self.alice, self.bob = Wallet(), Wallet()
        self.c = LocalCluster(4, genesis_extra={self.alice.address: 100 * UNIT})
        self.c.genesis = {self.alice.address: 100 * UNIT}
        self.c.nodes[0].open_store(self.path)

    def _run(self):
        c, n0 = self.c, self.c.nodes[0]
        n0.submit(self.alice.send(self.bob.address, 7 * UNIT, n0.ledger.epoch))
        c.run()
        for _ in range(4):
            c.epoch()

    def test_restart_restores_balances(self):
        self._run()
        n0 = self.c.nodes[0]
        again = fresh_copy(self.c, 0)
        self.assertEqual(again.open_store(self.path), n0.ledger.epoch)
        self.assertEqual(again.ledger.state_root(), n0.ledger.state_root())
        a = again.ledger.cell(self.alice.address).balance
        self.assertEqual(a, n0.ledger.cell(self.alice.address).balance)
        self.assertLess(a, 93 * UNIT, "the saved transfer is applied after restart")

    def test_tampered_file_is_rejected_not_trusted(self):
        self._run()
        with open(self.path) as f:
            lines = f.readlines()
        item = json.loads(lines[0])
        for d in item["proposal"]["txs"]:
            d["amount"] = 99 * UNIT          # edit the saved transfer
        lines[0] = json.dumps(item) + "\n"
        with open(self.path, "w") as f:
            f.writelines(lines)
        again = fresh_copy(self.c, 0)
        self.assertEqual(again.open_store(self.path), 0, "nothing replays past the edited epoch")
        self.assertEqual(again.ledger.cell(self.alice.address).balance, 100 * UNIT)
        with open(self.path) as f:
            self.assertEqual(f.read(), "", "file rewritten to what was verified")

    def test_half_written_last_line_is_ignored(self):
        self._run()
        n = self.c.nodes[0].ledger.epoch
        with open(self.path, "a") as f:
            f.write('{"proposal": {"epo')
        again = fresh_copy(self.c, 0)
        self.assertEqual(again.open_store(self.path), n)


if __name__ == "__main__":
    unittest.main()
