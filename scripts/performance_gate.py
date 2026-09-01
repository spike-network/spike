#!/usr/bin/env python3
"""Evaluate same-run Criterion comparisons against committed policy."""

import argparse
import json
from pathlib import Path
import sys


def load_json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"cannot read {path}: {error}") from error


def evaluate(criterion_dir: Path, policy_path: Path):
    policy = load_json(policy_path)
    if policy.get("schema_version") != 1:
        raise ValueError("unsupported performance policy schema")
    groups = policy.get("groups")
    default_threshold = policy.get("default_max_regression_pct")
    if not isinstance(groups, dict) or not groups:
        raise ValueError("performance policy has no benchmark groups")
    if not isinstance(default_threshold, (int, float)) or default_threshold <= 0:
        raise ValueError("invalid default regression threshold")

    observations = {group: [] for group in groups}
    for estimate_path in sorted(criterion_dir.glob("*/**/change/estimates.json")):
        relative = estimate_path.relative_to(criterion_dir)
        group = relative.parts[0]
        if group not in observations:
            continue
        estimate = load_json(estimate_path).get("median")
        if not isinstance(estimate, dict):
            raise ValueError(f"missing median estimate in {estimate_path}")
        interval = estimate.get("confidence_interval")
        if not isinstance(interval, dict):
            raise ValueError(f"missing confidence interval in {estimate_path}")
        point = estimate.get("point_estimate")
        lower = interval.get("lower_bound")
        upper = interval.get("upper_bound")
        if not all(isinstance(value, (int, float)) for value in (point, lower, upper)):
            raise ValueError(f"invalid median estimate in {estimate_path}")
        threshold = groups[group].get("max_regression_pct", default_threshold)
        if not isinstance(threshold, (int, float)) or threshold <= 0:
            raise ValueError(f"invalid regression threshold for {group}")
        observations[group].append(
            {
                "benchmark": str(relative.parent.parent),
                "median_change_pct": point * 100.0,
                "confidence_interval_pct": [lower * 100.0, upper * 100.0],
                "max_regression_pct": float(threshold),
                "status": "regression" if lower * 100.0 > threshold else "pass",
            }
        )

    missing = sorted(
        group
        for group, values in observations.items()
        if not values and groups[group].get("required", True)
    )
    regressions = [
        result
        for values in observations.values()
        for result in values
        if result["status"] == "regression"
    ]
    return {
        "schema_version": 1,
        "ok": not missing and not regressions,
        "criterion_dir": str(criterion_dir),
        "policy": str(policy_path),
        "missing_groups": missing,
        "regressions": regressions,
        "groups": observations,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--criterion-dir", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = evaluate(args.criterion_dir, args.policy)
    except ValueError as error:
        print(f"performance gate evidence error: {error}", file=sys.stderr)
        return 2
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
