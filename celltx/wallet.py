"""Builds and signs transactions, tracking its own nonce and chain head."""
from .crypto import KeyPair
from .ledger import ZERO32
from .tx import Tx, TxType, pad_addr


class Wallet:
    def __init__(self, kp: KeyPair = None, chain_id: int = 7001, fee: int = 1000):
        self.kp = kp or KeyPair()
        self.chain_id, self.fee = chain_id, fee
        self.nonce, self.head = 0, ZERO32

    @property
    def address(self) -> bytes:
        return self.kp.address

    def sync(self, ledger) -> None:
        c = ledger.cells.get(self.address)
        if c:
            self.nonce, self.head = c.nonce, c.head

    def _make(self, type_, link, amount, epoch, ttl=20) -> Tx:
        tx = Tx(self.chain_id, int(type_), self.address, self.nonce + 1, self.head, link,
                amount, self.fee, epoch + ttl).signed(self.kp)
        self.nonce, self.head = tx.nonce, tx.hash
        return tx

    def send(self, to: bytes, amount: int, epoch: int) -> Tx:
        return self._make(TxType.SEND, pad_addr(to), amount, epoch)

    def receive(self, send_tx: Tx, epoch: int) -> Tx:
        return self.receive_hash(send_tx.hash, send_tx.amount, epoch)

    def receive_hash(self, send_hash: bytes, amount: int, epoch: int) -> Tx:
        return self._make(TxType.RECV, send_hash, amount, epoch)

    def lock(self, amount: int, epoch: int) -> Tx:
        return self._make(TxType.LOCK, bytes(32), amount, epoch)

    def unlock(self, amount: int, epoch: int) -> Tx:
        return self._make(TxType.UNLOCK, bytes(32), amount, epoch)
