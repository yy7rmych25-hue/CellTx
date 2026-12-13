"""12-word recovery phrase for a CellTx wallet.

Words and checksum follow BIP-39 (128 bits of randomness + 4 checksum bits, English list),
so the phrase is familiar to users and typos are caught. The words are then stretched with
PBKDF2-HMAC-SHA512 under a CellTx-only salt into the 64-byte secret (Ed25519 seed + ML-DSA
seed), so a CellTx phrase never yields the same keys as some other wallet's."""
import hashlib
import os
import secrets

from .crypto import KeyPair

_HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(_HERE, "bip39_english.txt"), encoding="utf-8") as _f:
    WORDS = [w.strip() for w in _f if w.strip()]
assert len(WORDS) == 2048 and hashlib.sha256(("\n".join(WORDS) + "\n").encode()).hexdigest() == \
    "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda", "wordlist damaged"
_INDEX = {w: i for i, w in enumerate(WORDS)}
SALT = b"CellTx-mnemonic-v1"


class MnemonicError(ValueError):
    pass


def generate(entropy: bytes = None) -> str:
    ent = entropy if entropy is not None else secrets.token_bytes(16)
    if len(ent) != 16:
        raise MnemonicError("need 16 bytes of entropy")
    bits = int.from_bytes(ent, "big") << 4 | hashlib.sha256(ent).digest()[0] >> 4
    return " ".join(WORDS[(bits >> (11 * (11 - i))) & 0x7FF] for i in range(12))


def normalize(phrase: str) -> list:
    words = phrase.lower().split()
    if len(words) != 12:
        raise MnemonicError(f"need 12 words, got {len(words)}")
    bad = [w for w in words if w not in _INDEX]
    if bad:
        raise MnemonicError("not in the word list: " + ", ".join(bad))
    bits = 0
    for w in words:
        bits = bits << 11 | _INDEX[w]
    ent = (bits >> 4).to_bytes(16, "big")
    if bits & 0xF != hashlib.sha256(ent).digest()[0] >> 4:
        raise MnemonicError("checksum does not match: a word is wrong or out of order")
    return words


def to_secret(phrase: str) -> bytes:
    words = normalize(phrase)
    return hashlib.pbkdf2_hmac("sha512", " ".join(words).encode(), SALT, 100_000, 64)


def keypair(phrase: str) -> KeyPair:
    return KeyPair.from_secret(to_secret(phrase))
