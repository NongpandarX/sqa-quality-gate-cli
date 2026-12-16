"""Quality Gate Evaluator & SARIF 2.1.0 Reporter for CI/CD Pipelines."""

from __future__ import annotations

from dataclasses import asdict

from .metrics import FunctionMetric
from .security import SecurityFinding


def evaluate_quality_gate(
    metrics: list[FunctionMetric],
    findings: list[SecurityFinding],
    max_cc: int = 10,
    min_mi: float = 40.0,
) -> dict:
    cc_violations = [asdict(m) for m in metrics if m.cyclomatic_complexity > max_cc]
    mi_violations = [asdict(m) for m in metrics if m.maintainability_index < min_mi]
    high_sec = [asdict(f) for f in findings if f.severity == "high"]

    passed = len(cc_violations) == 0 and len(mi_violations) == 0 and len(high_sec) == 0
    return {
        "passed": passed,
        "summary": {
            "functions_analyzed": len(metrics),
            "max_cc_observed": max((m.cyclomatic_complexity for m in metrics), default=0),
            "avg_maintainability": round(
                sum(m.maintainability_index for m in metrics) / len(metrics), 1
            )
            if metrics
            else 100.0,
            "cc_violations": len(cc_violations),
            "mi_violations": len(mi_violations),
            "high_security_findings": len(high_sec),
        },
        "cc_violations": cc_violations,
        "mi_violations": mi_violations,
        "security_findings": [asdict(f) for f in findings],
    }


def to_sarif(findings: list[SecurityFinding]) -> dict:
    """Exports findings in GitHub Code Scanning SARIF 2.1.0 format."""
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "sqa-quality-gate-cli", "version": "1.0.0"}},
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": "error" if f.severity == "high" else "warning",
                        "message": {"text": f.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file},
                                    "region": {"startLine": f.lineno},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }
