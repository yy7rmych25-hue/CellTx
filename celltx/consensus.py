"""Proof of Contribution epochs: committee lottery, >2/3 votes, capped rewards, slashing."""
import math
from dataclasses import dataclass, field

from .crypto import H, verify
from .ledger import FREEZE_EPOCHS, Ledger, TxError
from .tx import Tx


@dataclass
class Params:
    chain_id: int = 7001              # testnet id; mainnet must use a different id
    committee_size: int = 21
    stake_cap_share: float = 0.001    # K = 0.1% of supply counted per node
    reward_cap_mult: float = 3.0      # one node earns at most 3x the average
    node_share: float = 0.6           # share of new coins to nodes; rest to interest pool
    epochs_per_year: int = 3_153_600  # 10-second epochs
    i0: float = 0.08
    i_min: float = 0.01
    tau_years: float = 4.0
    diversity_weight: float = 0.5     # bonus for nodes on less crowded networks
    slash_share: float = 0.10         # stake lost for signing two conflicting votes
    min_fee: int = 1000


@dataclass
class Validator:
    node_id: bytes      # address of the node key
    pubkey: bytes
    stake: int
    asn: str = "home"   # network group (ISP / data centre); used for the diversity bonus


def threshold(n: int) -> int:
    """Votes needed: more than 2/3 of the committee (15 of 21, 4 of 5)."""
    return (2 * n) // 3 + 1


def issuance_per_epoch(p: Params, epoch: int, supply: int) -> int:
    t = epoch / p.epochs_per_year
    i = p.i_min + (p.i0 - p.i_min) * math.exp(-t / p.tau_years)
    return int(i * supply / p.epochs_per_year)


def select_committee(seed: bytes, validators: list, p: Params, supply: int, scores: dict) -> list:
    """Weighted lottery without replacement (Efraimidis-Spirakis), seeded by the last state root.
    Weight = min(stake, K) * (1 + contribution score). Stake above K buys nothing."""
    K = int(supply * p.stake_cap_share)
    keyed = []
    for v in validators:
        w = min(v.stake, K) * (1 + scores.get(v.node_id, 0.0))
        if w <= 0:
            continue
        u = (int.from_bytes(H(b"LOTTERY", seed, v.node_id), "big") + 1) / (2 ** 256 + 1)
        keyed.append((math.log(u) / w, v.node_id))
    keyed.sort(reverse=True)
    ids = {nid for _, nid in keyed[: p.committee_size]}
    return [v for v in validators if v.node_id in ids]


def split_rewards(pool: int, members: list, p: Params, all_validators: list) -> tuple[dict, int]:
    """Share `pool` among members with a diversity bonus and a per-node cap.
    Returns ({node_id: amount}, leftover) ; leftover goes to the interest pool."""
    if not members:
        return {}, pool
    total = len(all_validators)
    def weight(v):
        crowd = sum(1 for o in all_validators if o.asn == v.asn) / total
        return 1 + p.diversity_weight * (1 - crowd)
    ws = {v.node_id: weight(v) for v in members}
    wsum = sum(ws.values())
    cap = int(p.reward_cap_mult * pool / len(members))
    out = {nid: min(int(pool * w / wsum), cap) for nid, w in ws.items()}
    return out, pool - sum(out.values())


def proposal_hash(epoch: int, rnd: int, prev_root: bytes, tx_hashes: list, extra: bytes) -> bytes:
    return H(b"PROP", b"%d|%d" % (epoch, rnd), prev_root, *tx_hashes, extra)


def vote_msg(epoch: int, rnd: int, phash: bytes) -> bytes:
    return H(b"VOTE", b"%d|%d" % (epoch, rnd), phash)
