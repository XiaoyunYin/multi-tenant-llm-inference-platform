"""Recount the capacity pass lines and per-arm goodput from public measurements."""

import argparse
import json
from collections import defaultdict
from pathlib import Path

FOLDER = "experiments/capacity-and-ceilings"
ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SUMMARY = ROOT / FOLDER / "summary.json"


def passes(row):
    return row["scheduled"] > 0 and 100 * row["slo_met"] >= 95 * row["scheduled"]


def classify(rows):
    valid = [row for row in rows if row["valid"]]
    if any(not passes(row) for row in valid):
        return "fail"
    if len(valid) >= 2:
        return "pass"
    return "insufficient" if valid else "harness_invalid"


def capacity(rows):
    anchors, sweeps = defaultdict(list), defaultdict(lambda: defaultdict(list))
    for row in rows:
        cap, rate = row["cap"], row["rate"]
        if row["kind"] == "anchor":
            anchors[cap].append(
                {
                    "rate": rate,
                    "repeat": row["repeat"],
                    "status": ("pass" if passes(row) else "fail")
                    if row["valid"]
                    else "harness_invalid",
                }
            )
        else:
            sweeps[cap][rate].append(row)
    result = {}
    for cap in sorted(anchors.keys() | sweeps.keys()):
        grid = sorted(sweeps[cap])
        status = {rate: classify(sweeps[cap][rate]) for rate in grid}
        highest_passing = None
        for rate in grid:
            if status[rate] != "pass":
                break
            highest_passing = rate
        lowest_failing = next((rate for rate in grid if status[rate] == "fail"), None)
        result[str(cap)] = {
            "anchors": anchors[cap],
            "status": {format(rate, "g"): label for rate, label in status.items()},
            "highest_passing": highest_passing,
            "lowest_failing": lowest_failing,
            "non_monotone": lowest_failing is not None
            and any(rate > lowest_failing and status[rate] == "pass" for rate in grid),
        }
    return result


def arm_metrics(row):
    seconds = row["goodput_denominator_s"]
    victim = row["victim_slo_met"]
    neighbor = row["neighbor_slo_met"]
    scheduled = row["victim_scheduled"]
    return {
        "valid": row["valid"],
        "victim_attainment": victim / scheduled if scheduled else None,
        "victim_slo_goodput_per_s": victim / seconds,
        "neighbor_slo_goodput_per_s": neighbor / seconds
        if row["neighbor_scheduled"]
        else None,
        "aggregate_slo_goodput_per_s": (victim + neighbor) / seconds,
    }


def analyze(summary):
    return {
        "stage_a": capacity(summary["stage_a"]),
        "stage_b": {row["arm"]: arm_metrics(row) for row in summary["stage_b"]},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("summary", nargs="?", type=Path, default=DEFAULT_SUMMARY)
    args = parser.parse_args(argv)
    print(
        json.dumps(
            analyze(json.loads(args.summary.read_bytes())), indent=2, sort_keys=True
        )
    )


if __name__ == "__main__":
    main()
