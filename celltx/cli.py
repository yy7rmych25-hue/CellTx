"""Wallet commands. Talks to any node over an encrypted channel.

    python3 -m celltx.cli --network devnet/network.json new --out alice.key
    python3 -m celltx.cli --network devnet/network.json restore --out alice.key   (asks for the 12 words)
    python3 -m celltx.cli --network devnet/network.json balance --key alice.key
    python3 -m celltx.cli --network devnet/network.json send --key devnet/faucet.key --to <address> --amount 100
    python3 -m celltx.cli --network devnet/network.json receive --key alice.key
    python3 -m celltx.cli --network devnet/network.json status
Add --node node2 to talk to a different node (default: the first one).
"""
import argparse
import asyncio
import getpass
import json
import os

from .config import Network, load_key, save_key
from .mnemonic import MnemonicError, generate, keypair
from .net import client_request
from .tx import UNIT
from .wallet import Wallet


def fmt(x: int) -> str:
    return f"{x / UNIT:,.8f} CTX"


async def amain(a):
    if a.cmd in ("new", "restore"):
        return make_wallet(a)
    net = Network(a.network)
    peer = net.peers[a.node or next(iter(net.peers))]

    async def ask(msg):
        return await client_request(peer.host, peer.port, msg, peer.pubkey)

    async def wallet_for(path):
        kp, _ = load_key(path)
        w = Wallet(kp, net.params.chain_id, net.params.min_fee)
        c = await ask({"type": "QUERY", "what": "cell", "addr": kp.address.hex()})
        if c["exists"]:
            w.nonce, w.head = c["nonce"], bytes.fromhex(c["head"])
        return w, c

    if a.cmd == "balance":
        addr = a.addr or load_key(a.key)[0].address.hex()
        c = await ask({"type": "QUERY", "what": "cell", "addr": addr})
        p = await ask({"type": "QUERY", "what": "pending", "addr": addr})
        print("address ", addr)
        print("balance ", fmt(c.get("balance", 0)), " locked", fmt(c.get("locked", 0)))
        if p["sends"]:
            print("waiting ", fmt(sum(s["amount"] for s in p["sends"])), "to receive (run: receive)")
        if c.get("frozen_until", -1) >= c["epoch"]:
            print("FROZEN until epoch", c["frozen_until"])
    elif a.cmd == "send":
        w, c = await wallet_for(a.key)
        tx = w.send(bytes.fromhex(a.to), int(round(a.amount * UNIT)), c["epoch"])
        await ask({"type": "TX", "tx": tx.to_dict()})
        print("sent", fmt(tx.amount), "tx", tx.hash.hex()[:16], "- final in about one epoch")
    elif a.cmd == "receive":
        w, c = await wallet_for(a.key)
        p = await ask({"type": "QUERY", "what": "pending", "addr": w.address.hex()})
        for s in p["sends"]:
            tx = w.receive_hash(bytes.fromhex(s["hash"]), s["amount"], p["epoch"])
            await ask({"type": "TX", "tx": tx.to_dict()})
            print("receiving", fmt(s["amount"]))
        if not p["sends"]:
            print("nothing to receive")
    elif a.cmd == "status":
        for name, pr in net.peers.items():
            try:
                s = await client_request(pr.host, pr.port, {"type": "QUERY", "what": "status"}, pr.pubkey)
                print(json.dumps(s))
            except OSError as e:
                print(json.dumps({"name": name, "error": str(e)}))


def make_wallet(a):
    if os.path.exists(a.out):
        raise SystemExit(f"{a.out} already exists; pick another name so no wallet is overwritten")
    if a.cmd == "new":
        phrase = generate()
        kp = keypair(phrase)
        save_key(a.out, kp, a.out)
        print("new wallet", a.out, "address", kp.address.hex())
        print()
        print("RECOVERY WORDS (write them on paper, never photograph or share them):")
        for i, w in enumerate(phrase.split(), 1):
            print(f"  {i:2d}. {w}")
        print()
        print("These 12 words restore this wallet on any computer: celltx.cli restore")
    else:
        phrase = getpass.getpass("Type the 12 recovery words, separated by spaces (hidden): ")
        try:
            kp = keypair(phrase)
        except MnemonicError as e:
            raise SystemExit(f"cannot restore: {e}")
        save_key(a.out, kp, a.out)
        print("restored wallet", a.out, "address", kp.address.hex())


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--network", required=True)
    ap.add_argument("--node")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("new"); s.add_argument("--out", required=True)
    s = sub.add_parser("restore"); s.add_argument("--out", required=True)
    s = sub.add_parser("balance"); s.add_argument("--key"); s.add_argument("--addr")
    s = sub.add_parser("send"); s.add_argument("--key", required=True)
    s.add_argument("--to", required=True); s.add_argument("--amount", type=float, required=True)
    s = sub.add_parser("receive"); s.add_argument("--key", required=True)
    sub.add_parser("status")
    asyncio.run(amain(ap.parse_args()))


if __name__ == "__main__":
    main()
