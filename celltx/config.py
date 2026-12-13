"""Network config (network.json) and key files."""
import hashlib
import json
import os

from .consensus import Params, Validator
from .crypto import KeyPair, address_of
from .net import Peer


def save_key(path: str, kp: KeyPair, name: str) -> None:
    with open(path, "w") as f:
        json.dump({"name": name, "address": kp.address.hex(), "secret": kp.secret().hex()}, f)
    os.chmod(path, 0o600)


def load_key(path: str) -> tuple[KeyPair, str]:
    with open(path) as f:
        d = json.load(f)
    return KeyPair.from_secret(bytes.fromhex(d["secret"])), d.get("name", "")


class Network:
    def __init__(self, path: str):
        with open(path) as f:
            self.raw = json.load(f)
        r = self.raw
        self.params = Params(chain_id=r["chain_id"], **r.get("params", {}))
        self.epoch_seconds = r.get("epoch_seconds", 3.0)
        self.validators, self.peers = [], {}
        for v in r["validators"]:
            pub = bytes.fromhex(v["pubkey"])
            self.validators.append(Validator(address_of(pub), pub, v["stake"], v.get("asn", v["name"])))
            self.peers[v["name"]] = Peer(v["name"], v["host"], v["port"], pub)
        self.genesis = {bytes.fromhex(a): amt for a, amt in r["genesis"].items()}

    def chain_tag(self) -> str:
        """Short id of this chain's starting state (not hosts/ports), for naming data files."""
        r = self.raw
        core = {"chain_id": r["chain_id"], "params": r.get("params", {}), "genesis": r["genesis"],
                "validators": sorted((v["pubkey"], v["stake"]) for v in r["validators"])}
        return hashlib.sha256(json.dumps(core, sort_keys=True).encode()).hexdigest()[:8]
