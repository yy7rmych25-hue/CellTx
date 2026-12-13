"""In-memory cluster for tests: every broadcast reaches every other node, in order."""
from collections import deque

from .consensus import Params, Validator
from .crypto import KeyPair
from .node import Node
from .tx import UNIT


class LocalCluster:
    def __init__(self, n: int = 5, behaviours: dict = None, params: Params = None,
                 genesis_extra: dict = None, asns: list = None, stake: int = 50_000 * UNIT):
        self.p = params or Params()
        behaviours = behaviours or {}
        self.keys = [KeyPair() for _ in range(n)]
        asns = asns or ["home"] * n
        validators = [Validator(k.address, k.pubkey, stake, asns[i]) for i, k in enumerate(self.keys)]
        genesis = dict(genesis_extra or {})
        self.queue = deque()
        self.nodes = []
        for i, k in enumerate(self.keys):
            node = Node(k, genesis, validators, self.p, behaviours.get(i, "honest"),
                        broadcast=self._make_bcast(i), name=f"n{i}")
            self.nodes.append(node)

    def _make_bcast(self, i):
        return lambda m: self.queue.extend((j, m) for j in range(len(self.nodes)) if j != i)

    def run(self, max_steps: int = 100_000) -> None:
        steps = 0
        while self.queue and steps < max_steps:
            j, m = self.queue.popleft()
            self.nodes[j].handle(m)
            steps += 1

    def epoch(self, timeouts: int = 0) -> None:
        """Drive one epoch: leaders propose, messages flow; on timeout the next member leads."""
        for _ in range(timeouts + 1):
            start = [n.ledger.epoch for n in self.nodes]
            for n in self.nodes:
                n.tick()
            self.run()
            if all(n.ledger.epoch > s for n, s in zip(self.nodes, start)):
                return
            for n in self.nodes:
                n.timeout()

    def honest(self):
        return [n for n in self.nodes if n.behaviour == "honest"]
