"""Run one CellTx node from network.json.

    python3 -m celltx.run --network devnet/network.json --key devnet/node1.key
"""
import argparse
import asyncio
import time

from .config import Network, load_key
from .net import NetNode
from .node import Node


async def amain(net_path: str, key_path: str, quiet: bool):
    net = Network(net_path)
    kp, name = load_key(key_path)
    me = net.peers.get(name)
    if me is None or me.pubkey != kp.pubkey:
        raise SystemExit(f"{key_path} does not belong to any node in {net_path}")
    node = Node(kp, net.genesis, net.validators, net.params, name=name)
    if not quiet:
        node.printer = lambda line: print(time.strftime("%H:%M:%S"), line, flush=True)
    nn = NetNode(node, name, me.port, net.peers)
    await nn.start()
    print(f"{name} listening on port {me.port}; peers: {', '.join(nn.peers)}; "
          f"epoch every {net.epoch_seconds}s", flush=True)
    await nn.epoch_loop(net.epoch_seconds)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--network", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    try:
        asyncio.run(amain(a.network, a.key, a.quiet))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
