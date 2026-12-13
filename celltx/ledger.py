"""Cell ledger: one chain of transactions per account, checked by the 7 steps of the security doc."""
import copy
from dataclasses import dataclass

from .crypto import ADDR_LEN, PUBKEY_LEN, SIG_LEN, H, address_of, verify
from .tx import Tx, TxType, key_hash

ZERO32 = bytes(32)
MAX_EXPIRY_WINDOW = 30   # a tx may expire at most 30 epochs ahead
FREEZE_EPOCHS = 10       # a cell caught double-spending is frozen this long


class TxError(Exception):
    def __init__(self, code: str, msg: str = ""):
        super().__init__(f"{code}: {msg}" if msg else code)
        self.code = code


@dataclass
class Cell:
    balance: int = 0
    locked: int = 0
    nonce: int = 0
    head: bytes = ZERO32
    pubkey: bytes = b""
    frozen_until: int = -1
    rotate_to: bytes = b""   # set by ROTATE: hash of the only key allowed next


class Ledger:
    def __init__(self, chain_id: int, genesis: dict, min_fee: int = 1000):
        self.chain_id = chain_id
        self.min_fee = min_fee
        self.cells: dict[bytes, Cell] = {a: Cell(balance=v) for a, v in genesis.items()}
        self.pending_sends: dict[bytes, tuple[bytes, int]] = {}   # send hash -> (to, amount)
        self.epoch = 0
        self.supply = sum(genesis.values())
        self.burned = 0
        self.interest_pool = 0
        self.node_fee_pool = 0   # 1/3 of fees, paid to the committee with the next rewards

    def cell(self, addr: bytes) -> Cell:
        return self.cells.setdefault(addr, Cell())

    def copy(self) -> "Ledger":
        return copy.deepcopy(self)

    # ---- the 7 checks (fast ones first) -------------------------------------
    def check(self, tx: Tx) -> None:
        # 1. format, version, chain id
        if tx.version != 1 or tx.chain_id != self.chain_id:
            raise TxError("wrong_chain", "version or chain_id does not match this network")
        if tx.type not in TxType.__members__.values():
            raise TxError("bad_type")
        if len(tx.cell) != ADDR_LEN or len(tx.prev) != 32 or len(tx.link) != 32 \
                or len(tx.pubkey) != PUBKEY_LEN or len(tx.sig) != SIG_LEN:
            raise TxError("bad_format")
        if tx.amount < 0 or tx.fee < 0:
            raise TxError("bad_amount")
        # 2. expiry and minimum fee
        if not (self.epoch <= tx.expiry <= self.epoch + MAX_EXPIRY_WINDOW):
            raise TxError("expired", f"expiry {tx.expiry}, epoch {self.epoch}")
        if tx.fee < self.min_fee:
            raise TxError("fee_too_low")
        # 3. ownership, nonce and chain position
        if not self.owns(tx.cell, tx.pubkey):
            raise TxError("not_owner", "this key does not control the cell")
        c = self.cells.get(tx.cell, Cell())
        if c.frozen_until >= self.epoch:
            raise TxError("frozen", f"cell frozen until epoch {c.frozen_until}")
        if tx.nonce != c.nonce + 1 or tx.prev != c.head:
            raise TxError("bad_nonce", f"expected nonce {c.nonce + 1}")
        # 4. balance
        if tx.type == TxType.SEND or tx.type == TxType.LOCK:
            if c.balance < tx.amount + tx.fee:
                raise TxError("insufficient_funds")
        elif tx.type == TxType.UNLOCK:
            if c.locked < tx.amount or c.balance < tx.fee:
                raise TxError("insufficient_funds")
        elif tx.type == TxType.ROTATE:
            if tx.amount != 0 or c.balance < tx.fee:
                raise TxError("insufficient_funds" if tx.amount == 0 else "bad_amount")
        elif tx.type == TxType.RECV:
            ps = self.pending_sends.get(tx.link)
            if ps is None:
                raise TxError("no_such_send", "nothing to receive, or already received")
            if ps[0] != tx.cell or ps[1] != tx.amount:
                raise TxError("recv_mismatch")
            if c.balance + tx.amount < tx.fee:
                raise TxError("insufficient_funds")
        # 5. signatures (Ed25519 + ML-DSA, both required)
        if not verify(tx.pubkey, tx.hash, tx.sig):
            raise TxError("bad_signature")

    def apply(self, tx: Tx) -> None:
        self.check(tx)
        c = self.cell(tx.cell)
        if tx.type == TxType.SEND:
            c.balance -= tx.amount
            self.pending_sends[tx.hash] = (tx.recipient, tx.amount)
        elif tx.type == TxType.RECV:
            c.balance += tx.amount
            del self.pending_sends[tx.link]
        elif tx.type == TxType.LOCK:
            c.balance -= tx.amount
            c.locked += tx.amount
        elif tx.type == TxType.UNLOCK:
            c.locked -= tx.amount
            c.balance += tx.amount
        elif tx.type == TxType.ROTATE:
            c.rotate_to = tx.link
        c.balance -= tx.fee
        # fee split: 1/3 burned, 1/3 to nodes, the rest to the interest pool
        burn, to_nodes = tx.fee // 3, tx.fee // 3
        self.burned += burn
        self.supply -= burn
        self.node_fee_pool += to_nodes
        self.interest_pool += tx.fee - burn - to_nodes
        c.nonce, c.head, c.pubkey = tx.nonce, tx.hash, tx.pubkey
        if tx.type != TxType.ROTATE:
            c.rotate_to = b""

    def owns(self, addr: bytes, pubkey: bytes) -> bool:
        """Who may sign for a cell: the key named by a pending ROTATE, else the bound key,
        else (a fresh cell) the key whose address it is."""
        c = self.cells.get(addr)
        if c and c.rotate_to:
            return key_hash(pubkey) == c.rotate_to
        if c and c.pubkey:
            return pubkey == c.pubkey
        return address_of(pubkey) == addr

    def force_rotate(self, addr: bytes, new_key_hash: bytes) -> None:
        """Hand a cell to a new key through an approved recovery rule (no signature from the old key)."""
        self.cell(addr).rotate_to = new_key_hash

    def freeze(self, addr: bytes, until: int) -> None:
        self.cell(addr).frozen_until = max(self.cell(addr).frozen_until, until)

    def mint(self, addr: bytes, amount: int) -> None:
        self.cell(addr).balance += amount
        self.supply += amount

    def state_root(self) -> bytes:
        parts = [b"%d|%d|%d" % (self.epoch, self.node_fee_pool, self.interest_pool)]
        for a in sorted(self.cells):
            c = self.cells[a]
            parts.append(a + c.head + b"%d|%d|%d|%d" % (c.balance, c.locked, c.nonce, c.frozen_until) + c.rotate_to)
        for h in sorted(self.pending_sends):
            to, amt = self.pending_sends[h]
            parts.append(h + to + b"%d" % amt)
        return H(*parts)
