"""Tier 2: paying with a palm (vein scan) + PIN at a certified terminal, no phone needed.

This is a SIMULATION of the step-4 design doc. What is real here: the key derivation chain
(palm reading -> fuzzy extractor -> scrypt with salt and PIN -> hybrid Ed25519 + ML-DSA key),
the ledger ROTATE transaction, and the checks. What is simulated: the palm itself (a random
bit vector read with noise), liveness, the clock, and Tier2Policy, which stands in for rules
the nodes would enforce in consensus later.

The fuzzy extractor uses a repetition code. It tolerates noisy readings but leaks too much
about real (non-uniform) vein data; a real system needs a stronger code and a security review.
"""
import hashlib
import os
from dataclasses import dataclass, field

from .crypto import H, KeyPair, verify
from .ledger import Ledger, TxError
from .tx import UNIT, Tx, TxType, key_hash, pad_addr

REP = 15                 # each key bit is spread over 15 palm bits; majority vote decodes
KEY_BITS = 128
PALM_BITS = KEY_BITS * REP
MINUTE, HOUR = 60, 3600

TIER1_MAX = 2_000 * UNIT       # palm + PIN
TIER2_MAX = 20_000 * UNIT      # + second palm, 10 min hold
HOLD_SECONDS = 10 * MINUTE
LIMIT_RAISE_DELAY = 24 * HOUR
RECOVERY_DELAY = 24 * HOUR
GUARDIANS_NEEDED = 3


# ---- the simulated body -----------------------------------------------------------
class Palm:
    """A person's palm vein pattern. scan() returns a noisy reading, like a real sensor."""

    def __init__(self, seed: bytes = None):
        self.bits = _bits(seed or os.urandom(PALM_BITS // 8), PALM_BITS)

    def scan(self, noise: float = 0.05, live: bool = True) -> "Reading":
        r = int.from_bytes(os.urandom(PALM_BITS // 8), "big")
        flips = [1 if ((r >> i) & 1) and _rand() < noise * 2 else 0 for i in range(PALM_BITS)]
        return Reading([b ^ f for b, f in zip(self.bits, flips)], live)


@dataclass
class Reading:
    bits: list
    live: bool          # did the sensor see blood flowing? (a fake hand or a photo: False)


def _rand() -> float:
    return int.from_bytes(os.urandom(4), "big") / 2 ** 32


def _bits(data: bytes, n: int) -> list:
    v = int.from_bytes(data, "big")
    return [(v >> i) & 1 for i in range(n)]


def _pack(bits: list) -> bytes:
    return sum(b << i for i, b in enumerate(bits)).to_bytes((len(bits) + 7) // 8, "big")


# ---- fuzzy extractor (code-offset with a repetition code) ---------------------------
def fe_enroll(reading: Reading) -> tuple[bytes, bytes]:
    """Returns (R, helper). R is a stable secret; helper is public and reveals no R by itself."""
    R = os.urandom(KEY_BITS // 8)
    code = [b for b in _bits(R, KEY_BITS) for _ in range(REP)]
    helper = _pack([w ^ c for w, c in zip(reading.bits, code)])
    return R, helper


def fe_reproduce(reading: Reading, helper: bytes) -> bytes:
    noisy = [w ^ h for w, h in zip(reading.bits, _bits(helper, PALM_BITS))]
    key_bits = [1 if sum(noisy[i * REP:(i + 1) * REP]) > REP // 2 else 0 for i in range(KEY_BITS)]
    return _pack(key_bits)


def derive_key(R: bytes, salt: bytes, pin: str) -> KeyPair:
    """scrypt makes each PIN guess slow (the design doc names Argon2id; scrypt is in the stdlib)."""
    seed = hashlib.scrypt(R + pin.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=64)
    return KeyPair.from_secret(seed)


# ---- what the network stores per tier-2 account ----------------------------------
@dataclass
class Tier2Account:
    nickname: str
    address: bytes
    helper: bytes            # fuzzy-extractor helper for the main (left) palm
    salt: bytes
    aux_helper: bytes        # second palm
    aux_salt: bytes
    aux_pubkey: bytes
    guardians: list          # public keys of 5 trusted people
    limit: int = TIER1_MAX   # daily limit for single-factor payments
    pending_limit: tuple = None          # (new_limit, effective_at)
    pending_recovery: dict = None        # {"key_hash", "effective_at"}
    spent_today: int = 0


@dataclass
class Terminal:
    kp: KeyPair
    level: str = "shop"      # "shop" or "high" (e.g. a bank branch)

    def sign(self, msg: bytes) -> bytes:
        return self.kp.sign(msg)


@dataclass
class Payment:
    nickname: str
    tx: Tx
    terminal_pubkey: bytes
    terminal_sig: bytes
    aux_sig: bytes = b""           # second palm, needed above TIER1_MAX
    guardian_sigs: list = field(default_factory=list)   # needed above TIER2_MAX at a shop terminal


class Tier2Error(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class Tier2Policy:
    """Rules the nodes would check for tier-2 payments, run here over one ledger and a clock."""

    def __init__(self, ledger: Ledger):
        self.ledger = ledger
        self.now = 0
        self.accounts: dict[str, Tier2Account] = {}
        self.terminals: dict[bytes, Terminal] = {}     # certified terminals by public key
        self.suspended: set = set()
        self.held: dict[bytes, tuple] = {}             # tx hash -> (payment, release_at)

    # -- registry
    def certify(self, t: Terminal) -> None:
        self.terminals[t.kp.pubkey] = t

    def register(self, acct: Tier2Account) -> None:
        self.accounts[acct.nickname] = acct

    def _owner(self, a: "Tier2Account", owner: tuple, msg: bytes) -> None:
        pub, sig = owner
        if not (self.ledger.owns(a.address, pub) and verify(pub, msg, sig)):
            raise Tier2Error("bad_owner_signature")

    # -- payments
    def submit(self, p: Payment) -> str:
        a = self.accounts.get(p.nickname)
        if a is None or p.tx.cell != a.address:
            raise Tier2Error("unknown_account")
        t = self.terminals.get(p.terminal_pubkey)
        if t is None or p.terminal_pubkey in self.suspended:
            raise Tier2Error("terminal_not_certified")
        if not verify(p.terminal_pubkey, p.tx.hash, p.terminal_sig):
            raise Tier2Error("bad_terminal_signature")
        if a.pending_recovery:
            raise Tier2Error("account_in_recovery")
        self.ledger.check(p.tx)      # signature from the palm+PIN key, balance, nonce...
        amt = p.tx.amount
        if amt <= TIER1_MAX:
            if a.spent_today + amt > self._limit(a):
                raise Tier2Error("over_daily_limit")
            self._apply(a, p)
            return "done"
        if not verify(a.aux_pubkey, p.tx.hash, p.aux_sig):
            raise Tier2Error("second_palm_required")
        if amt > TIER2_MAX and t.level != "high":
            ok = {g for g, s in p.guardian_sigs if g in a.guardians and verify(g, p.tx.hash, s)}
            if len(ok) < 1:
                raise Tier2Error("guardian_or_high_terminal_required")
        self.held[p.tx.hash] = (p, self.now + HOLD_SECONDS)
        return "held"

    def cancel(self, tx_hash: bytes, owner: tuple) -> None:
        p, _ = self.held[tx_hash]
        self._owner(self.accounts[p.nickname], owner, H(b"CANCEL", tx_hash))
        del self.held[tx_hash]

    def advance(self, seconds: int) -> None:
        self.now += seconds
        for h, (p, at) in list(self.held.items()):
            if at <= self.now:
                del self.held[h]
                self._apply(self.accounts[p.nickname], p)
        for a in self.accounts.values():
            if a.pending_limit and a.pending_limit[1] <= self.now:
                a.limit, a.pending_limit = a.pending_limit[0], None
            if a.pending_recovery and a.pending_recovery["effective_at"] <= self.now:
                r = a.pending_recovery
                self.ledger.force_rotate(a.address, r["key_hash"])
                a.helper, a.salt, a.pending_recovery = r["helper"], r["salt"], None

    def _apply(self, a: Tier2Account, p: Payment) -> None:
        self.ledger.apply(p.tx)
        if p.tx.amount <= TIER1_MAX:
            a.spent_today += p.tx.amount

    def _limit(self, a: Tier2Account) -> int:
        return a.limit

    # -- limits: lowering is immediate, raising waits 24 h and the owner can cancel
    def set_limit(self, nickname: str, new_limit: int, owner: tuple) -> str:
        a = self.accounts[nickname]
        self._owner(a, owner, H(b"LIMIT", b"%d" % new_limit))
        if new_limit <= a.limit:
            a.limit, a.pending_limit = new_limit, None
            return "now"
        a.pending_limit = (new_limit, self.now + LIMIT_RAISE_DELAY)
        return "in_24h"

    def cancel_limit(self, nickname: str, owner: tuple) -> None:
        a = self.accounts[nickname]
        self._owner(a, owner, H(b"CANCEL-LIMIT"))
        a.pending_limit = None

    # -- recovery: 3 of 5 guardians, 24 h wait, the current key can cancel
    def start_recovery(self, nickname: str, new_pubkey: bytes, helper: bytes, salt: bytes,
                       sigs: list) -> None:
        """Guardians sign H(RECOVER, address, key_hash(new key)); the owner re-enrolled a palm."""
        a = self.accounts[nickname]
        kh = key_hash(new_pubkey)
        msg = H(b"RECOVER", a.address, kh)
        ok = {g for g, s in sigs if g in a.guardians and verify(g, msg, s)}
        if len(ok) < GUARDIANS_NEEDED:
            raise Tier2Error("not_enough_guardians")
        a.pending_recovery = {"key_hash": kh, "helper": helper, "salt": salt,
                              "effective_at": self.now + RECOVERY_DELAY}

    def cancel_recovery(self, nickname: str, owner: tuple) -> None:
        a = self.accounts[nickname]
        self._owner(a, owner, H(b"CANCEL-RECOVERY"))
        a.pending_recovery = None


# ---- the terminal side: from a hand on the scanner to a signed transaction ---------
def enroll(policy: Tier2Policy, nickname: str, left: Reading, right: Reading, pin: str,
           guardians: list) -> tuple[Tier2Account, KeyPair]:
    """Done once at a certified terminal. Raw readings are dropped when this returns."""
    if not (left.live and right.live):
        raise Tier2Error("liveness_failed")
    R, helper = fe_enroll(left)
    salt = os.urandom(32)
    kp = derive_key(R, salt, pin)
    R2, aux_helper = fe_enroll(right)
    aux_salt = os.urandom(32)
    aux = derive_key(R2, aux_salt, pin)
    acct = Tier2Account(nickname, kp.address, helper, salt, aux_helper, aux_salt, aux.pubkey, guardians)
    policy.register(acct)
    return acct, kp


def unlock_key(acct: Tier2Account, reading: Reading, pin: str, aux: bool = False) -> KeyPair:
    if not reading.live:
        raise Tier2Error("liveness_failed")
    helper, salt = (acct.aux_helper, acct.aux_salt) if aux else (acct.helper, acct.salt)
    return derive_key(fe_reproduce(reading, helper), salt, pin)


def make_payment(policy: Tier2Policy, terminal: Terminal, nickname: str, to: bytes, amount: int,
                 palm: Reading, pin: str, second_palm: Reading = None, guardians=()) -> Payment:
    a = policy.accounts[nickname]
    kp = unlock_key(a, palm, pin)
    c = policy.ledger.cells.get(a.address)
    tx = Tx(policy.ledger.chain_id, int(TxType.SEND), a.address, (c.nonce if c else 0) + 1,
            c.head if c else bytes(32), pad_addr(to), amount, policy.ledger.min_fee,
            policy.ledger.epoch + 20).signed(kp)
    aux_sig = unlock_key(a, second_palm, pin, aux=True).sign(tx.hash) if second_palm else b""
    gs = [(g.pubkey, g.sign(tx.hash)) for g in guardians]
    return Payment(nickname, tx, terminal.kp.pubkey, terminal.sign(tx.hash), aux_sig, gs)


def reenroll(reading: Reading, pin: str) -> tuple[KeyPair, bytes, bytes]:
    """A fresh palm enrollment for recovery: returns (key, helper, salt)."""
    if not reading.live:
        raise Tier2Error("liveness_failed")
    R, helper = fe_enroll(reading)
    salt = os.urandom(32)
    return derive_key(R, salt, pin), helper, salt


def owner_auth(kp: KeyPair, msg: bytes) -> tuple:
    return kp.pubkey, kp.sign(msg)


def rotate_salt(policy: Tier2Policy, nickname: str, palm: Reading, pin: str, new_pin: str = None) -> KeyPair:
    """After a leak: same palm, new salt -> new key. The ROTATE is signed by the old key."""
    a = policy.accounts[nickname]
    old = unlock_key(a, palm, pin)
    R, helper = fe_enroll(palm)
    salt = os.urandom(32)
    new = derive_key(R, salt, new_pin or pin)
    c = policy.ledger.cells[a.address]
    tx = Tx(policy.ledger.chain_id, int(TxType.ROTATE), a.address, c.nonce + 1, c.head,
            key_hash(new.pubkey), 0, policy.ledger.min_fee, policy.ledger.epoch + 20).signed(old)
    policy.ledger.apply(tx)
    a.helper, a.salt = helper, salt
    return new


__all__ = ["Palm", "Reading", "Terminal", "Tier2Policy", "Tier2Error", "Payment", "enroll",
           "unlock_key", "make_payment", "rotate_salt", "reenroll", "owner_auth", "fe_enroll", "fe_reproduce", "derive_key",
           "TIER1_MAX", "TIER2_MAX", "HOLD_SECONDS", "HOUR", "MINUTE", "TxError"]
