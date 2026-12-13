"""CellTx economic simulation (step 1).

Simulates supply, issuance, fee burn, lock ratio and staking yield month by month.
Formulas follow the step-1 concept doc:
  i(t)   = i_min + (i0 - i_min) * exp(-t / tau)
  y      = (alpha * i * S + 0.5 * F) / L
  alpha' = clip(alpha + k * (rho_target - rho), 0.2, 0.6)
People lock more coins when y beats an outside rate r_out and unlock when it does not.

Run:  python3 sim/economy_sim.py            -> prints yearly table, writes sim/results.csv
Only the Python standard library is used.
"""
import csv
import math
import os
from dataclasses import dataclass


@dataclass
class Params:
    name: str = "baseline"
    years: int = 20
    steps_per_year: int = 12
    S0: float = 100_000_000.0      # genesis supply
    i0: float = 0.08               # starting issuance per year
    i_min: float = 0.01            # issuance floor per year
    tau: float = 4.0               # issuance decay time (years)
    alpha0: float = 0.40           # share of issuance to the interest pool
    k: float = 0.10                # alpha adjustment speed per step
    rho_target: float = 0.30       # target lock ratio
    rho0: float = 0.10             # starting lock ratio
    r_out: float = 0.04            # outside rate people compare against
    beta: float = 0.5              # how strongly people react to yield gap (per year)
    velocity: float = 2.0          # coin turnover per year at full adoption
    fee_rate: float = 0.001        # fee per unit of volume
    adopt_mid: float = 6.0         # year when adoption hits 50%
    adopt_k: float = 0.8           # adoption curve steepness
    shock_year: float = -1         # year of a panic unlock (-1 = none)
    shock_size: float = 0.0        # share of locked coins unlocked in the shock


def issuance_rate(p: Params, t: float) -> float:
    return p.i_min + (p.i0 - p.i_min) * math.exp(-t / p.tau)


def adoption(p: Params, t: float) -> float:
    return 1.0 / (1.0 + math.exp(-p.adopt_k * (t - p.adopt_mid)))


def run(p: Params):
    dt = 1.0 / p.steps_per_year
    S, rho, alpha = p.S0, p.rho0, p.alpha0
    rows = []
    year_start_S = S
    shock_done = False
    for step in range(p.years * p.steps_per_year):
        t = step * dt
        i = issuance_rate(p, t)
        F = p.fee_rate * p.velocity * adoption(p, t) * S        # fees per year
        L = max(rho * S, 1.0)
        y = (alpha * i * S + F / 3) / L                      # yield per year on locked coins

        minted = i * S * dt
        burned = F / 3 * dt                                     # fee split: 1/3 burn, 1/3 nodes, 1/3 interest
        node_income = (1 - alpha) * i * S + F / 3
        S += minted - burned

        # people's response to the yield gap
        rho += p.beta * (y - p.r_out) * dt
        if p.shock_year >= 0 and not shock_done and t >= p.shock_year:
            rho *= (1 - p.shock_size)
            shock_done = True
        rho = min(max(rho, 0.01), 0.95)

        # automatic balancing of the interest share
        alpha = min(max(alpha + p.k * (p.rho_target - rho), 0.2), 0.6)

        if (step + 1) % p.steps_per_year == 0:
            year = (step + 1) // p.steps_per_year
            rows.append({
                "scenario": p.name,
                "year": year,
                "supply_m": round(S / 1e6, 3),
                "net_inflation_pct": round((S / year_start_S - 1) * 100, 3),
                "issuance_pct": round(i * 100, 3),
                "lock_ratio_pct": round(rho * 100, 2),
                "staking_apy_pct": round(y * 100, 3),
                "real_apy_pct": round(((1 + y) / (S / year_start_S) - 1) * 100, 3),
                "alpha": round(alpha, 3),
                "node_income_from_fees_pct": round(100 * (F / 3) / node_income, 1),
            })
            year_start_S = S
    return rows


SCENARIOS = [
    Params(name="baseline"),
    Params(name="high_usage", velocity=8.0, adopt_mid=4.0),
    Params(name="panic_year5", shock_year=5.0, shock_size=0.6),
]


def main():
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results.csv")
    all_rows = []
    for p in SCENARIOS:
        rows = run(p)
        all_rows += rows
        print(f"\n== {p.name} ==")
        print(f"{'yr':>3} {'supply(M)':>10} {'infl%':>7} {'lock%':>6} {'APY%':>7} {'realAPY%':>8} {'alpha':>6} {'fee%node':>8}")
        for r in rows:
            print(f"{r['year']:>3} {r['supply_m']:>10.2f} {r['net_inflation_pct']:>7.2f} "
                  f"{r['lock_ratio_pct']:>6.1f} {r['staking_apy_pct']:>7.2f} {r['real_apy_pct']:>8.2f} {r['alpha']:>6.2f} {r['node_income_from_fees_pct']:>8.1f}")
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(all_rows[0].keys()))
        w.writeheader()
        w.writerows(all_rows)
    print(f"\nwrote {out}")


if __name__ == "__main__":
    main()
