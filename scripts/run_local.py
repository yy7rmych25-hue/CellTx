"""Step 3.1 demo: 5 CellTx nodes on ports 9001-9005 of this computer, talking over TCP.

    python3 scripts/run_local.py            # all honest
    python3 scripts/run_local.py --attack   # node 4 tries to double-spend and node 2 equivocates
"""
import argparse
import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from celltx.consensus import Params, Validator          # noqa: E402
from celltx.crypto import KeyPair                       # noqa: E402
from celltx.net import NetNode, Peer, client_request    # noqa: E402
from celltx.node import Node                            # noqa: E402
from celltx.tx import UNIT                              # noqa: E402
from celltx.wallet import Wallet                        # noqa: E402

PORTS = [9001, 9002, 9003, 9004, 9005]


def ctx(x: int) -> str:
    return f"{x / UNIT:,.8f} CTX"


async def main(attack: bool, seconds: float, interval: float):
    p = Params(epochs_per_year=100)  # accelerated: 100 epochs = 1 "year" so rewards are visible
    keys = [KeyPair() for _ in PORTS]
    asns = ["home-A", "home-B", "dc-1", "dc-1", "home-C"]
    vals = [Validator(k.address, k.pubkey, 50_000 * UNIT, asns[i]) for i, k in enumerate(keys)]
    alice, bob, carol = Wallet(chain_id=p.chain_id), Wallet(chain_id=p.chain_id), Wallet(chain_id=p.chain_id)
    genesis = {alice.address: 1_000 * UNIT}
    behaviours = {2: "equivocate"} if attack else {}
    nodes = [Node(k, genesis, vals, p, behaviours.get(i, "honest"), name=f"node{i + 1}")
             for i, k in enumerate(keys)]
    peers = {f"node{i + 1}": Peer(f"node{i + 1}", "127.0.0.1", port, k.pubkey)
             for i, (k, port) in enumerate(zip(keys, PORTS))}
    tcp = [NetNode(n, f"node{i + 1}", port, peers, "127.0.0.1")
           for i, (n, port) in enumerate(zip(nodes, PORTS))]

    async def submit_over_tcp(port, tx):
        await client_request("127.0.0.1", port, {"type": "TX", "tx": tx.to_dict()})
    for t in tcp:
        await t.start()
    loops = [asyncio.create_task(t.epoch_loop(interval)) for t in tcp]
    print(f"5 nodes listening on {PORTS} (encrypted channels), epoch every {interval}s")

    send = alice.send(bob.address, 300 * UNIT, 0)
    await submit_over_tcp(9001, send)
    print("alice -> bob 300 CTX sent to node1")
    if attack:
        alice.nonce, alice.head = 0, bytes(32)
        evil = alice.send(carol.address, 300 * UNIT, 0)
        await submit_over_tcp(9005, evil)
        print("ATTACK: alice also signs the same coins to carol, sent to node5")

    while nodes[0].ledger.epoch < 2:
        await asyncio.sleep(0.1)
    final_send = next(h for h in nodes[0].ledger.pending_sends)
    winner = send if final_send == send.hash else evil
    receiver = bob if winner is send else carol
    receiver.sync(nodes[0].ledger)
    await submit_over_tcp(9003, receiver.receive(winner, nodes[0].ledger.epoch))
    await asyncio.sleep(seconds)
    for l in loops:
        l.cancel()

    print("\n=== result ===")
    L = nodes[0].ledger
    for name, w in [("alice", alice), ("bob", bob), ("carol", carol)]:
        c = L.cells.get(w.address)
        extra = f" (caught double-spending: frozen until epoch {c.frozen_until})" if c and c.frozen_until >= 0 else ""
        print(f"{name:6} {ctx(c.balance if c else 0)}{extra}")
    for n in nodes:
        reward = n.ledger.cells.get(n.id)
        print(f"{n.name}: epoch {n.ledger.epoch}, root {n.ledger.state_root().hex()[:12]}, "
              f"stake {ctx(n.validators[n.id].stake)}, rewards {ctx(reward.balance if reward else 0)}")
    roots = {n.ledger.state_root() for n in nodes if n.behaviour == "honest"}
    print("honest nodes agree on state:", "YES" if len(roots) == 1 else "NO")
    print(f"supply {ctx(L.supply)}, burned fees {ctx(L.burned)}")
    if attack:
        print("\nnode1 log (attack events):")
        for e in nodes[0].events:
            if "double" in e or "slashed" in e or "dropped" in e or "reject" in e:
                print("  ", e)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--attack", action="store_true")
    ap.add_argument("--seconds", type=float, default=5)
    ap.add_argument("--interval", type=float, default=0.5)
    a = ap.parse_args()
    asyncio.run(main(a.attack, a.seconds, a.interval))
