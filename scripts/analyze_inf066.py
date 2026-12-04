"""Recalculate the paired routing result from the published aggregate summary."""

import argparse
import json
from fractions import Fraction
from math import comb, sqrt
from pathlib import Path
from statistics import mean, median, stdev

DEFAULT_SUMMARY = Path(__file__).resolve().parents[1] / "experiments/routing-rerun/summary.json"
PAIR_ORDER = {"p1": "AB", "p2": "BA", "p3": "BA", "p4": "AB", "p5": "AB", "p6": "BA"}
POLICIES = {"A": "round_robin", "B": "hash_affinity"}
T_CRITICAL_90_DF5 = 2.0150483733330233


def analyze(summary):
    if {pair["pair"]: pair["order"] for pair in summary["pairs"]} != PAIR_ORDER or len(
        summary["pairs"]
    ) != 6:
        raise ValueError("Expected six pairs in their registered orders")
    effects = {}
    passing_guardrails = {}
    cache_hits = dict.fromkeys(POLICIES, 0)
    cache_queries = dict.fromkeys(POLICIES, 0)
    for pair in summary["pairs"]:
        order, runs = pair["order"], pair["runs"]
        if [run["policy"] for run in runs] != [POLICIES[arm] for arm in order]:
            raise ValueError("Run policies differ from pair order")
        if any(run["validity"] for run in runs):
            raise ValueError("Expected valid runs")
        arms = dict(zip(order, runs, strict=True))
        a, b = arms["A"], arms["B"]
        scheduled = a["scheduled"]
        if not scheduled or scheduled != b["scheduled"]:
            raise ValueError("Pair denominators differ")
        effect = float(Fraction(100 * (b["good"] - a["good"]), scheduled))
        effects[pair["pair"]] = effect
        winner, other = (b, a) if effect > 0 else (a, b)
        other_p95 = other["p95_ttft_s"]
        passing_guardrails[pair["pair"]] = (
            effect != 0
            and min(a["ttft_samples"], b["ttft_samples"]) >= 400
            and winner["p95_ttft_s"] <= max(1.10 * other_p95, other_p95 + 0.1)
        )
        for arm, run in arms.items():
            cache_hits[arm] += sum(row["hits"] for row in run["prefix_cache_tokens"].values())
            cache_queries[arm] += sum(row["queries"] for row in run["prefix_cache_tokens"].values())

    values = list(effects.values())
    center = mean(values)
    margin = T_CRITICAL_90_DF5 * stdev(values) / sqrt(len(values))
    positive = sum(effect > 0 for effect in values)
    negative = sum(effect < 0 for effect in values)
    n = positive + negative
    decision = "inconclusive at six pairs"
    if all(passing_guardrails.values()):
        if min(values) > 5:
            decision = "decisive B"
        elif max(values) < -5:
            decision = "decisive A"
    return {
        "decision": decision,
        "effects_pp": effects,
        "guardrail_pass": passing_guardrails,
        "pooled_cache_hit_ratio": {arm: cache_hits[arm] / cache_queries[arm] for arm in POLICIES},
        "uncertainty": {
            "mean_pp": center,
            "median_pp": median(values),
            "paired_t_90_interval_pp": [center - margin, center + margin],
            "sign_test_p": min(
                1, 2 * sum(comb(n, i) for i in range(min(positive, negative) + 1)) / 2**n
            ),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("summary", nargs="?", type=Path, default=DEFAULT_SUMMARY)
    args = parser.parse_args()
    print(json.dumps(analyze(json.loads(args.summary.read_bytes())), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
