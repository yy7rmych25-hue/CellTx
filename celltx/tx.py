"""Transaction format. Field order and sizes follow the step-2 security doc."""
import struct
from dataclasses import dataclass, field, replace
from enum import IntEnum

from .crypto import ADDR_LEN, H, KeyPair

UNIT = 10 ** 8  # 1 CTX = 10^8 base units


class TxType(IntEnum):
    SEND = 1
    RECV = 2
    LOCK = 3
    UNLOCK = 4
    ROTATE = 5   # link = key_hash(new public key); the next tx must be signed by that key


@dataclass(frozen=True)
class Tx:
    chain_id: int
    type: int
    cell: bytes          # sender / owner address (20 bytes)
    nonce: int           # previous nonce + 1
    prev: bytes          # hash of the cell's previous tx (32 bytes)
    link: bytes          # SEND: recipient address padded to 32; RECV: hash of the matching SEND
    amount: int
    fee: int
    expiry: int          # last epoch in which this tx may be included
    pubkey: bytes = b""
    sig: bytes = field(default=b"", compare=False)
    version: int = 1

    def body(self) -> bytes:
        return (struct.pack(">BIB", self.version, self.chain_id, self.type) + self.cell
                + struct.pack(">Q", self.nonce) + self.prev + self.link
                + self.amount.to_bytes(16, "big") + self.fee.to_bytes(16, "big")
                + struct.pack(">Q", self.expiry) + self.pubkey)

    @property
    def hash(self) -> bytes:
        return H(b"CTX-TX", self.body())

    def signed(self, kp: KeyPair) -> "Tx":
        unsigned = replace(self, pubkey=kp.pubkey, sig=b"")
        return replace(unsigned, sig=kp.sign(unsigned.hash))

    @property
    def recipient(self) -> bytes:
        return self.link[:ADDR_LEN]

    def to_dict(self) -> dict:
        d = {k: getattr(self, k) for k in self.__dataclass_fields__}
        return {k: (v.hex() if isinstance(v, bytes) else v) for k, v in d.items()}

    @classmethod
    def from_dict(cls, d: dict) -> "Tx":
        b = {"cell", "prev", "link", "pubkey", "sig"}
        return cls(**{k: (bytes.fromhex(v) if k in b else v) for k, v in d.items()})


def key_hash(pubkey: bytes) -> bytes:
    return H(b"CTX-KEY", pubkey)


def pad_addr(addr: bytes) -> bytes:
    return addr + bytes(32 - len(addr))
