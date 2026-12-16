"""Unit tests for AST Complexity, Security Scanner, BVA, Pairwise & SARIF Reporter."""

from __future__ import annotations

import unittest
from itertools import combinations

from src.quality_gate.metrics import analyze_python_source
from src.quality_gate.reporter import evaluate_quality_gate, to_sarif
from src.quality_gate.security import scan_python_security
from src.quality_gate.testgen import generate_bva_cases, generate_pairwise_matrix


class TestSqaQualityGate(unittest.TestCase):
    def test_cyclomatic_complexity_calculation(self):
        code = """
def classify(x, y):
    if x > 0 and y > 0:
        for i in range(x):
            if i == y:
                return "hit"
    elif x < 0:
        return "neg"
    return "zero"
"""
        metrics = analyze_python_source(code, "sample.py")
        self.assertEqual(len(metrics), 1)
        # Base 1 + if(1) + BoolOp(1) + for(1) + if(1) + elif(1) = 6
        self.assertEqual(metrics[0].cyclomatic_complexity, 6)
        self.assertGreater(metrics[0].maintainability_index, 40.0)

    def test_security_scanner_catches_high_risk_patterns(self):
        vuln = """
import subprocess, hashlib
api_key = "supersecretvalue12345"
def run_bad(cmd):
    subprocess.run(cmd, shell=True)
    eval("1+1")
    return hashlib.md5(b"x").hexdigest()
"""
        findings = scan_python_security(vuln, "vuln.py")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SEC001", rule_ids)
        self.assertIn("SEC101", rule_ids)
        self.assertIn("SEC103", rule_ids)
        self.assertIn("SEC104", rule_ids)

        gate = evaluate_quality_gate([], findings)
        self.assertFalse(gate["passed"])
        sarif = to_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), len(findings))

    def test_bva_robustness_generation(self):
        cases = generate_bva_cases(1, 100, robust=True)
        self.assertEqual(cases["valid"], [1, 2, 50, 99, 100])
        self.assertEqual(cases["invalid"], [0, 101])

    def test_pairwise_achieves_100_percent_pair_coverage(self):
        params = {
            "browser": ["Chrome", "Firefox", "Edge"],
            "os": ["Windows", "Linux", "macOS"],
            "db": ["PostgreSQL", "MySQL", "SQLite"],
            "auth": ["JWT", "Session"],
        }
        matrix = generate_pairwise_matrix(params)
        # Full Cartesian product is 3*3*3*2 = 54; pairwise should be dramatically smaller
        self.assertLess(len(matrix), 20)

        # Verify every single 2-way pair is covered
        keys = list(params.keys())
        for k1, k2 in combinations(keys, 2):
            for v1 in params[k1]:
                for v2 in params[k2]:
                    self.assertTrue(any(row[k1] == v1 and row[k2] == v2 for row in matrix))


if __name__ == "__main__":
    unittest.main()
