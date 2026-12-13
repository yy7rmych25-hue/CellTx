"""Encrypted, authenticated channel between nodes (and from wallets to nodes).

Handshake (3 messages), modelled on Noise XX with a post-quantum half:
  1. initiator -> responder: its id (or "client"), ephemeral X25519 key, ephemeral ML-KEM-768 key, nonce
  2. responder -> initiator: its id, ephemeral X25519 key, ML-KEM ciphertext, nonce, hybrid signature
  3. initiator -> responder: hybrid signature (validators only; wallets stay anonymous)
Session keys = HKDF(X25519 secret || ML-KEM secret). Breaking the channel needs BOTH broken.
Every frame after that is ChaCha20-Poly1305 with a counter nonce, so tampering, reordering
and replay inside a connection are all detected.
"""
import asyncio
import json
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .crypto import H, KeyPair, verify

MAX_FRAME = 16 * 1024 * 1024
CLIENT = "client"


class HandshakeError(Exception):
    pass


async def _send_frame(w: asyncio.StreamWriter, data: bytes) -> None:
    w.write(struct.pack(">I", len(data)) + data)
    await w.drain()


async def _recv_frame(r: asyncio.StreamReader) -> bytes:
    n = struct.unpack(">I", await r.readexactly(4))[0]
    if n > MAX_FRAME:
        raise HandshakeError("frame too large")
    return await r.readexactly(n)


def _keys(ss: bytes, transcript: bytes) -> tuple[bytes, bytes]:
    okm = HKDF(hashes.SHA256(), 64, transcript, b"CellTx channel v1").derive(ss)
    return okm[:32], okm[32:]


class Channel:
    def __init__(self, reader, writer, send_key: bytes, recv_key: bytes, peer_id: str):
        self.r, self.w, self.peer_id = reader, writer, peer_id
        self._tx, self._rx = ChaCha20Poly1305(send_key), ChaCha20Poly1305(recv_key)
        self._tn = self._rn = 0
        self._lock = asyncio.Lock()

    async def send(self, msg: dict) -> None:
        async with self._lock:
            nonce = struct.pack(">IQ", 0, self._tn)
            self._tn += 1
            await _send_frame(self.w, self._tx.encrypt(nonce, json.dumps(msg).encode(), None))

    async def recv(self) -> dict:
        nonce = struct.pack(">IQ", 0, self._rn)
        self._rn += 1
        return json.loads(self._rx.decrypt(nonce, await _recv_frame(self.r), None))

    def close(self):
        self.w.close()


async def connect(host: str, port: int, kp: KeyPair | None, expect_pubkey: bytes | None,
                  my_id: str = CLIENT) -> Channel:
    """Open a channel. `expect_pubkey` pins the responder's key; None accepts any (wallet use)."""
    r, w = await asyncio.open_connection(host, port, limit=MAX_FRAME)
    ex, kx = X25519PrivateKey.generate(), mlkem.MLKEM768PrivateKey.generate()
    hello = {"id": my_id, "x": ex.public_key().public_bytes_raw().hex(),
             "k": kx.public_key().public_bytes_raw().hex(), "n": os.urandom(16).hex()}
    await _send_frame(w, json.dumps(hello).encode())
    reply = json.loads(await _recv_frame(r))
    transcript = H(b"CTX-HS", json.dumps(hello, sort_keys=True).encode(),
                   bytes.fromhex(reply["x"]), bytes.fromhex(reply["ct"]),
                   bytes.fromhex(reply["n"]), reply["id"].encode(), bytes.fromhex(reply["pub"]))
    rpub = bytes.fromhex(reply["pub"])
    if expect_pubkey is not None and rpub != expect_pubkey:
        raise HandshakeError("responder is not the node we expected")
    if not verify(rpub, transcript, bytes.fromhex(reply["sig"])):
        raise HandshakeError("bad responder signature")
    ss = ex.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(reply["x"]))) \
        + kx.decapsulate(bytes.fromhex(reply["ct"]))
    if kp is not None and my_id != CLIENT:
        await _send_frame(w, json.dumps({"sig": kp.sign(H(transcript, b"initiator")).hex()}).encode())
    k_i2r, k_r2i = _keys(ss, transcript)
    return Channel(r, w, k_i2r, k_r2i, reply["id"])


async def accept(reader, writer, kp: KeyPair, my_id: str, known: dict) -> Channel:
    """Responder side. `known` maps validator id -> pubkey; unknown ids must say 'client'."""
    hello = json.loads(await _recv_frame(reader))
    if hello["id"] != CLIENT and hello["id"] not in known:
        raise HandshakeError(f"unknown node {hello['id']!r}")
    ex = X25519PrivateKey.generate()
    ss_k, ct = mlkem.MLKEM768PublicKey.from_public_bytes(bytes.fromhex(hello["k"])).encapsulate()
    ss = ex.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(hello["x"]))) + ss_k
    reply = {"id": my_id, "x": ex.public_key().public_bytes_raw().hex(), "ct": ct.hex(),
             "n": os.urandom(16).hex(), "pub": kp.pubkey.hex()}
    transcript = H(b"CTX-HS", json.dumps(hello, sort_keys=True).encode(),
                   bytes.fromhex(reply["x"]), ct, bytes.fromhex(reply["n"]),
                   my_id.encode(), kp.pubkey)
    reply["sig"] = kp.sign(transcript).hex()
    await _send_frame(writer, json.dumps(reply).encode())
    if hello["id"] != CLIENT:
        fin = json.loads(await _recv_frame(reader))
        if not verify(known[hello["id"]], H(transcript, b"initiator"), bytes.fromhex(fin["sig"])):
            raise HandshakeError(f"node {hello['id']!r} failed to prove its identity")
    k_i2r, k_r2i = _keys(ss, transcript)
    return Channel(reader, writer, k_r2i, k_i2r, hello["id"])
