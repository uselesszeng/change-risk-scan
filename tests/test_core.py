"""确定性回归测试：三个可复现案例 + 空输入。

运行：PYTHONPATH=src python -m unittest discover -s tests -v
"""

import json
import os
import unittest

from change_risk_scan import scan, to_json

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = os.path.join(os.path.dirname(HERE), "cases")


def read(name: str) -> str:
    with open(os.path.join(CASES, name), "r", encoding="utf-8") as fh:
        return fh.read()


class TestCases(unittest.TestCase):
    def test_case1_low_risk(self):
        r = scan(read("case1_low_risk.diff"))
        s = r["summary"]
        self.assertEqual(s["files_changed"], 2)
        self.assertEqual(s["by_severity"]["high"], 0)
        self.assertEqual(s["by_severity"]["medium"], 0)
        self.assertEqual(s["risk_level"], "low")
        self.assertEqual(s["findings"], len(r["findings"]))

    def test_case2_high_risk(self):
        r = scan(read("case2_high_risk.diff"))
        s = r["summary"]
        rules = {f["rule"] for f in r["findings"]}
        for expected in ("secret", "dangerous-call", "sql-destructive",
                         "auth-change", "db-migration", "test-touched", "dependency"):
            self.assertIn(expected, rules, expected)
        self.assertEqual(s["risk_level"], "high")
        self.assertGreaterEqual(s["by_severity"]["high"], 3)
        files = {f["file"] for f in r["findings"]}
        self.assertIn("src/auth/login.py", files)
        self.assertIn("migrations/0007_drop_legacy.sql", files)

    def test_case3_boundary(self):
        r = scan(read("case3_boundary.diff"))
        s = r["summary"]
        self.assertEqual(s["added_lines"], 0)
        self.assertEqual(s["findings"], 0)
        self.assertEqual(s["risk_level"], "low")

    def test_empty_input(self):
        r = scan("")
        self.assertEqual(r["summary"]["added_lines"], 0)
        self.assertEqual(r["summary"]["findings"], 0)
        self.assertEqual(r["summary"]["risk_level"], "low")

    def test_deterministic(self):
        text = read("case2_high_risk.diff")
        a = to_json(scan(text))
        b = to_json(scan(text))
        self.assertEqual(a, b)
        self.assertEqual(json.loads(a)["schema"], "change-risk-scan/1")


if __name__ == "__main__":
    unittest.main()
