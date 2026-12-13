"""TCP transport: each node listens on its own port and sends JSON lines to its peers."""
import asyncio
import json

LIMIT = 16 * 1024 * 1024


class TcpNode:
    def __init__(self, node, port: int, peer_ports: list, host: str = "127.0.0.1"):
        self.node, self.port, self.host = node, port, host
        self.queues = {p: asyncio.Queue() for p in peer_ports if p != port}
        node.broadcast = self.broadcast

    def broadcast(self, m: dict) -> None:
        line = (json.dumps(m) + "\n").encode()
        for q in self.queues.values():
            q.put_nowait(line)

    async def _handle_conn(self, reader, writer):
        try:
            while line := await reader.readline():
                try:
                    self.node.handle(json.loads(line))
                except Exception as e:          # a bad message must never crash the node
                    self.node.log("bad message:", e)
        finally:
            writer.close()

    async def _sender(self, peer: int, q: asyncio.Queue):
        writer = None
        while True:
            line = await q.get()
            while True:
                try:
                    if writer is None:
                        _, writer = await asyncio.open_connection(self.host, peer, limit=LIMIT)
                    writer.write(line)
                    await writer.drain()
                    break
                except OSError:
                    writer = None
                    await asyncio.sleep(0.2)

    async def start(self):
        self.server = await asyncio.start_server(self._handle_conn, self.host, self.port, limit=LIMIT)
        self.tasks = [asyncio.create_task(self._sender(p, q)) for p, q in self.queues.items()]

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


async def submit_over_tcp(port: int, tx, host: str = "127.0.0.1") -> None:
    _, w = await asyncio.open_connection(host, port, limit=LIMIT)
    w.write((json.dumps({"type": "TX", "tx": tx.to_dict()}) + "\n").encode())
    await w.drain()
    w.close()
