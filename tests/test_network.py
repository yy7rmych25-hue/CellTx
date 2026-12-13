"""Encrypted channels and a real 3-node network over localhost TCP, built from network.json."""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import unittest

from celltx.config import Network, load_key
from celltx.crypto import KeyPair
from celltx.net import NetNode, client_request
from celltx.node import Node
from celltx.secure import CLIENT, HandshakeError, accept, connect
from celltx.tx import UNIT
from celltx.wallet import Wallet

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


async def _server(kp, name, known, port, inbox):
    async def on_conn(r, w):
        try:
            ch = await accept(r, w, kp, name, known)
            inbox.append(("ok", ch.peer_id, await ch.recv()))
        except Exception as e:
            inbox.append(("refused", type(e).__name__, str(e)))
        finally:
            w.close()
    return await asyncio.start_server(on_conn, "127.0.0.1", port)


class TestSecureChannel(unittest.TestCase):
    def run_case(self, coro):
        return asyncio.run(coro)

    def test_handshake_and_message(self):
        async def go():
            a, b, inbox = KeyPair(), KeyPair(), []
            srv = await _server(b, "nodeB", {"nodeA": a.pubkey}, 9411, inbox)
            ch = await connect("127.0.0.1", 9411, a, b.pubkey, "nodeA")
            await ch.send({"hello": 1}); await asyncio.sleep(0.2)
            srv.close(); return inbox
        inbox = self.run_case(go())
        self.assertEqual(inbox, [("ok", "nodeA", {"hello": 1})])

    def test_wrong_server_key_is_detected(self):
        async def go():
            real, fake, inbox = KeyPair(), KeyPair(), []
            srv = await _server(fake, "nodeB", {}, 9412, inbox)   # attacker answers instead of nodeB
            try:
                await connect("127.0.0.1", 9412, None, real.pubkey)
            finally:
                srv.close()
        with self.assertRaises(HandshakeError):
            self.run_case(go())

    def test_impersonating_a_validator_is_refused(self):
        async def go():
            a, b, mallory, inbox = KeyPair(), KeyPair(), KeyPair(), []
            srv = await _server(b, "nodeB", {"nodeA": a.pubkey}, 9413, inbox)
            try:
                ch = await connect("127.0.0.1", 9413, mallory, b.pubkey, "nodeA")   # claims to be nodeA
                await ch.send({"x": 1})
            except Exception:
                pass
            await asyncio.sleep(0.2); srv.close(); return inbox
        inbox = self.run_case(go())
        self.assertEqual(inbox[0][0], "refused")

    def test_tampered_frame_is_rejected(self):
        async def go():
            a, b, inbox = KeyPair(), KeyPair(), []
            srv = await _server(b, "nodeB", {}, 9414, inbox)
            ch = await connect("127.0.0.1", 9414, None, b.pubkey)
            real_write = ch.w.write
            ch.w.write = lambda data: real_write(data[:-1] + bytes([data[-1] ^ 1]))  # flip one bit on the wire
            await ch.send({"amount": 1}); await asyncio.sleep(0.2)
            srv.close(); return inbox
        inbox = self.run_case(go())
        self.assertEqual(inbox[0][0], "refused")
        self.assertEqual(inbox[0][1], "InvalidTag")


class TestDevnet(unittest.TestCase):
    def test_three_nodes_from_network_json(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run([sys.executable, "-m", "celltx.devnet", "--out", d, "--epoch-seconds", "0.3",
                            "--nodes", "node1=127.0.0.1:9421", "node2=127.0.0.1:9422", "node3=127.0.0.1:9423"],
                           cwd=ROOT, check=True, capture_output=True)
            net = Network(os.path.join(d, "network.json"))
            keys = {n: load_key(os.path.join(d, f"{n}.key"))[0] for n in ("node1", "node2", "node3")}
            faucet = load_key(os.path.join(d, "faucet.key"))[0]

            async def go():
                nns = []
                for name, kp in keys.items():
                    node = Node(kp, net.genesis, net.validators, net.params, name=name)
                    nn = NetNode(node, name, net.peers[name].port, net.peers, "127.0.0.1")
                    await nn.start(); nns.append(nn)
                loops = [asyncio.create_task(nn.epoch_loop(net.epoch_seconds)) for nn in nns]
                fw, bob = Wallet(faucet, net.params.chain_id), Wallet(chain_id=net.params.chain_id)
                send = fw.send(bob.address, 42 * UNIT, 0)
                p1 = net.peers["node1"]
                await client_request(p1.host, p1.port, {"type": "TX", "tx": send.to_dict()}, p1.pubkey)
                for _ in range(100):
                    await asyncio.sleep(0.1)
                    if all(send.hash in nn.node.ledger.pending_sends for nn in nns):
                        break
                p3 = net.peers["node3"]       # bob receives through a different node
                pend = await client_request(p3.host, p3.port,
                                            {"type": "QUERY", "what": "pending", "addr": bob.address.hex()})
                rx = bob.receive_hash(bytes.fromhex(pend["sends"][0]["hash"]), 42 * UNIT, pend["epoch"])
                await client_request(p3.host, p3.port, {"type": "TX", "tx": rx.to_dict()})
                for _ in range(100):
                    await asyncio.sleep(0.1)
                    if all(bob.address in nn.node.ledger.cells for nn in nns):
                        break
                status = await client_request(p3.host, p3.port, {"type": "QUERY", "what": "status"})
                for t in loops:
                    t.cancel()
                return nns, bob, status

            nns, bob, status = asyncio.run(go())
            self.assertEqual({nn.node.ledger.cells[bob.address].balance for nn in nns}, {42 * UNIT - 1000})
            self.assertIsNotNone(status["finality_seconds"]["median"])

    def test_late_node_catches_up(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run([sys.executable, "-m", "celltx.devnet", "--out", d, "--epoch-seconds", "0.2",
                            "--nodes"] + [f"node{i}=127.0.0.1:943{i}" for i in range(1, 5)],
                           cwd=ROOT, check=True, capture_output=True)
            net = Network(os.path.join(d, "network.json"))

            def make(name):
                kp = load_key(os.path.join(d, f"{name}.key"))[0]
                node = Node(kp, net.genesis, net.validators, net.params, name=name)
                return NetNode(node, name, net.peers[name].port, net.peers, "127.0.0.1")

            async def go():
                early = [make(f"node{i}") for i in (1, 2, 3)]     # 3 of 4 is enough to finalize
                for nn in early:
                    await nn.start()
                loops = [asyncio.create_task(nn.epoch_loop(net.epoch_seconds)) for nn in early]
                while early[0].node.ledger.epoch < 8:
                    await asyncio.sleep(0.1)
                late = make("node4")                               # starts 8+ epochs behind
                await late.start()
                loops.append(asyncio.create_task(late.epoch_loop(net.epoch_seconds)))
                for _ in range(150):
                    await asyncio.sleep(0.1)
                    if late.node.ledger.epoch >= early[0].node.ledger.epoch - 1 and late.node.ledger.epoch > 8:
                        break
                for t in loops:
                    t.cancel()
                return early, late

            early, late = asyncio.run(go())
            self.assertGreater(late.node.ledger.epoch, 8)
            e = late.node.ledger.epoch
            same = [n for n in early if n.node.ledger.epoch == e]
            if same:
                self.assertEqual(late.node.ledger.state_root(), same[0].node.ledger.state_root())


if __name__ == "__main__":
    unittest.main()
