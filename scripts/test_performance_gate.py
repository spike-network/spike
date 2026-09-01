#!/usr/bin/env python3
import json
from pathlib import Path
import tempfile
import unittest

from performance_gate import evaluate


GROUPS = ["router_domains", "router_gateway_rules", "ss_tcp", "ss_udp", "vmess"]


class PerformanceGateTests(unittest.TestCase):
    def fixture(self, changes=None, omit=None):
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name)
        criterion = root / "criterion"
        policy = root / "policy.json"
        policy.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "default_max_regression_pct": 20,
                    "groups": {group: {"max_regression_pct": 10} for group in GROUPS},
                }
            )
        )
        changes = changes or {}
        for group in GROUPS:
            if group == omit:
                continue
            point, lower, upper = changes.get(group, (0.02, -0.01, 0.05))
            path = criterion / group / "case" / "change" / "estimates.json"
            path.parent.mkdir(parents=True)
            path.write_text(
                json.dumps(
                    {
                        "median": {
                            "point_estimate": point,
                            "confidence_interval": {
                                "lower_bound": lower,
                                "upper_bound": upper,
                            },
                        }
                    }
                )
            )
        return temporary, criterion, policy

    def test_accepts_noise_below_threshold(self):
        temporary, criterion, policy = self.fixture()
        self.addCleanup(temporary.cleanup)
        self.assertTrue(evaluate(criterion, policy)["ok"])

    def test_rejects_statistically_supported_regression(self):
        temporary, criterion, policy = self.fixture(
            changes={"ss_tcp": (0.18, 0.12, 0.24)}
        )
        self.addCleanup(temporary.cleanup)
        report = evaluate(criterion, policy)
        self.assertFalse(report["ok"])
        self.assertEqual(report["regressions"][0]["benchmark"], "ss_tcp/case")

    def test_rejects_missing_group_evidence(self):
        temporary, criterion, policy = self.fixture(omit="vmess")
        self.addCleanup(temporary.cleanup)
        report = evaluate(criterion, policy)
        self.assertFalse(report["ok"])
        self.assertEqual(report["missing_groups"], ["vmess"])

    def test_allows_missing_optional_group_evidence(self):
        temporary, criterion, policy = self.fixture(omit="vmess")
        self.addCleanup(temporary.cleanup)
        config = json.loads(policy.read_text())
        config["groups"]["vmess"]["required"] = False
        policy.write_text(json.dumps(config))

        report = evaluate(criterion, policy)

        self.assertTrue(report["ok"])
        self.assertEqual(report["missing_groups"], [])


if __name__ == "__main__":
    unittest.main()
