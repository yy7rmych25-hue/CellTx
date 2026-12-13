"""Network transport over encrypted channels (see secure.py).

Validators connect to each other by name; wallets connect as anonymous clients and may only
send transactions and queries.
"""
import asyncio
import statistics
from dataclasses import dataclass

from .crypto import address_of
from .secure import CLIENT, HandshakeError, MAX_FRAME, accept, connect


@dataclass
class Peer:
    name: str
    host: str
    port: int
    pubkey: bytes


class NetNode:
    def __init__(self, node, name: str, port: int, peers: dict, listen_host: str = "0.0.0.0"):
        self.node, self.name, self.port, self.listen_host = node, name, port, listen_host
        self.peers = {n: p for n, p in peers.items() if n != name}
        self.known = {n: p.pubkey for n, p in self.peers.items()}
        self.queues = {n: asyncio.Queue() for n in self.peers}
        self.connected: set = set()
        self.addr2name = {address_of(p.pubkey).hex(): n for n, p in self.peers.items()}
        node.broadcast = self.broadcast
        node.send_to = self.send_to

    def send_to(self, addr_hex: str, m: dict) -> None:
        name = self.addr2name.get(addr_hex)
        if name:
            self.queues[name].put_nowait(m)

    def broadcast(self, m: dict) -> None:
        for q in self.queues.values():
            q.put_nowait(m)

    async def _sender(self, name: str, q: asyncio.Queue):
        peer, ch, pending = self.peers[name], None, None
        while True:
            if pending is None:
                pending = await q.get()
            try:
                if ch is None:
                    ch = await connect(peer.host, peer.port, self.node.kp, peer.pubkey, self.name)
                    if name not in self.connected:
                        self.connected.add(name)
                        self.node.log("secure channel up ->", name)
                await ch.send(pending)
                pending = None
            except (OSError, asyncio.IncompleteReadError, HandshakeError) as e:
                if ch is not None or name in self.connected:
                    self.node.log("lost", name, "-", type(e).__name__)
                    self.connected.discard(name)
                ch = None
                await asyncio.sleep(1.0)

    async def _on_conn(self, reader, writer):
        try:
            ch = await accept(reader, writer, self.node.kp, self.name, self.known)
        except (HandshakeError, ValueError, KeyError, asyncio.IncompleteReadError) as e:
            self.node.log("refused connection:", e)
            writer.close()
            return
        try:
            while True:
                m = await ch.recv()
                if ch.peer_id == CLIENT:
                    if m.get("type") == "QUERY":
                        await ch.send(self.query(m))
                    elif m.get("type") == "TX":
                        self.node.handle(m)
                        await ch.send({"ok": True})
                else:
                    self.node.handle(m)
        except asyncio.IncompleteReadError:
            pass
        except Exception as e:      # tampered frame, bad JSON, ...: drop this connection only
            self.node.log("dropped connection from", ch.peer_id, "-", type(e).__name__)
        finally:
            writer.close()

    def query(self, m: dict) -> dict:
        L, what = self.node.ledger, m.get("what")
        if what == "cell":
            c = L.cells.get(bytes.fromhex(m["addr"]))
            if c is None:
                return {"exists": False, "epoch": L.epoch}
            return {"exists": True, "epoch": L.epoch, "balance": c.balance, "locked": c.locked,
                    "nonce": c.nonce, "head": c.head.hex(), "frozen_until": c.frozen_until}
        if what == "pending":
            to = bytes.fromhex(m["addr"])
            return {"epoch": L.epoch, "sends": [{"hash": h.hex(), "amount": amt}
                                                for h, (dst, amt) in L.pending_sends.items() if dst == to]}
        if what == "status":
            lat = self.node.latencies[-200:]
            et = self.node.epoch_times[-50:]
            gaps = [b - a for a, b in zip(et, et[1:])]
            return {"name": self.name, "epoch": L.epoch, "root": L.state_root().hex(),
                    "supply": L.supply, "mempool": len(self.node.mempool),
                    "peers_connected": sorted(self.connected),
                    "finality_seconds": {"count": len(lat),
                                         "median": round(statistics.median(lat), 3) if lat else None,
                                         "max": round(max(lat), 3) if lat else None},
                    "epoch_seconds_median": round(statistics.median(gaps), 3) if gaps else None}
        return {"error": "unknown query"}

    async def start(self):
        self.server = await asyncio.start_server(self._on_conn, self.listen_host, self.port, limit=MAX_FRAME)
        self.tasks = [asyncio.create_task(self._sender(n, q)) for n, q in self.queues.items()]

    async def epoch_loop(self, interval: float, patience: int = 3):
        """Every `interval` seconds let the leader propose; after `patience` idle ticks, rotate leader."""
        last, idle = self.node.ledger.epoch, 0
        while True:
            await asyncio.sleep(interval)
            self.node.tick()
            if self.node.ledger.epoch == last:
                idle += 1
                if idle >= patience:
                    self.node.timeout()
                    idle = 0
            else:
                last, idle = self.node.ledger.epoch, 0


async def client_request(host: str, port: int, msg: dict, expect_pubkey: bytes = None) -> dict:
    ch = await connect(host, port, None, expect_pubkey)
    try:
        await ch.send(msg)
        return await ch.recv()
    finally:
        ch.close()
