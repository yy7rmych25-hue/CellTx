"""Hashing, hybrid keys and signatures.

Every signature is Ed25519 (64 bytes) followed by ML-DSA-44 (2420 bytes, NIST FIPS 204).
Both must verify. The prototype hashes with SHA3-256 from the standard library; the design
doc proposes BLAKE3, which can replace H() later without changing anything else.
"""
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

VERSION = 1
ED_PK, ED_SIG = 32, 64
ML_PK, ML_SIG = 1312, 2420
PUBKEY_LEN = ED_PK + ML_PK
SIG_LEN = ED_SIG + ML_SIG
ADDR_LEN = 20


def H(*parts: bytes) -> bytes:
    """SHA3-256 over length-prefixed parts, so ('ab','c') never collides with ('a','bc')."""
    h = hashlib.sha3_256()
    for p in parts:
        h.update(len(p).to_bytes(4, "big"))
        h.update(p)
    return h.digest()


def address_of(pubkey: bytes) -> bytes:
    return H(bytes([VERSION]), pubkey)[:ADDR_LEN]


def _raw_pub(pub) -> bytes:
    return pub.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


class KeyPair:
    def __init__(self, ed: Ed25519PrivateKey = None, ml: "mldsa.MLDSA44PrivateKey" = None):
        self.ed = ed or Ed25519PrivateKey.generate()
        self.ml = ml or mldsa.MLDSA44PrivateKey.generate()
        self.pubkey = _raw_pub(self.ed.public_key()) + _raw_pub(self.ml.public_key())
        self.address = address_of(self.pubkey)

    def sign(self, msg: bytes) -> bytes:
        return self.ed.sign(msg) + self.ml.sign(msg)

    def secret(self) -> bytes:
        """64 bytes: Ed25519 seed + ML-DSA seed. Keep this private."""
        return self.ed.private_bytes_raw() + self.ml.private_bytes_raw()

    @classmethod
    def from_secret(cls, secret: bytes) -> "KeyPair":
        return cls(Ed25519PrivateKey.from_private_bytes(secret[:32]),
                   mldsa.MLDSA44PrivateKey.from_seed_bytes(secret[32:64]))


def verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    """True only if BOTH signatures are valid for this exact message and key."""
    if len(pubkey) != PUBKEY_LEN or len(sig) != SIG_LEN:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pubkey[:ED_PK]).verify(sig[:ED_SIG], msg)
        mldsa.MLDSA44PublicKey.from_public_bytes(pubkey[ED_PK:]).verify(sig[ED_SIG:], msg)
        return True
    except (InvalidSignature, ValueError):
        return False
