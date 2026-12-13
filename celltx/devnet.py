"""Create a test network: keys for every node, a faucet wallet, and network.json.

    python3 -m celltx.devnet --nodes node1=192.168.1.10 node2=192.168.1.11 node3=192.168.1.12

Copy the whole output folder to every computer. Each computer then runs only its own node.
"""
import argparse
import json
import os

from .config import save_key
from .crypto import KeyPair
from .tx import UNIT


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--nodes", nargs="+", required=True, help="name=host or name=host:port")
    ap.add_argument("--out", default="devnet")
    ap.add_argument("--port", type=int, default=9100, help="default port when none is given")
    ap.add_argument("--chain-id", type=int, default=7001)
    ap.add_argument("--epoch-seconds", type=float, default=3.0)
    ap.add_argument("--faucet", type=int, default=1_000_000, help="CTX given to faucet.key at start")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    validators = []
    for spec in a.nodes:
        name, hostport = spec.split("=", 1)
        host, _, port = hostport.partition(":")
        kp = KeyPair()
        save_key(os.path.join(a.out, f"{name}.key"), kp, name)
        validators.append({"name": name, "host": host, "port": int(port or a.port),
                           "pubkey": kp.pubkey.hex(), "stake": 50_000 * UNIT, "asn": name})
    faucet = KeyPair()
    save_key(os.path.join(a.out, "faucet.key"), faucet, "faucet")
    net = {"chain_id": a.chain_id, "epoch_seconds": a.epoch_seconds,
           "params": {"epochs_per_year": 3_153_600},
           "validators": validators, "genesis": {faucet.address.hex(): a.faucet * UNIT}}
    with open(os.path.join(a.out, "network.json"), "w") as f:
        json.dump(net, f, indent=2)
    print(f"wrote {a.out}/network.json, faucet.key and " + ", ".join(f"{v['name']}.key" for v in validators))
    print("Copy the folder to every computer. Keep the .key files private.")


if __name__ == "__main__":
    main()
