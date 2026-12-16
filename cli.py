"""CLI entry point for SQA Quality Gate scanning and BVA/Pairwise test generation."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from src.quality_gate.metrics import analyze_directory
from src.quality_gate.reporter import evaluate_quality_gate, to_sarif
from src.quality_gate.security import scan_directory_security
from src.quality_gate.testgen import generate_bva_cases, generate_pairwise_matrix


def main() -> None:
    parser = argparse.ArgumentParser(description="SQA Quality Gate CLI & Test Case Generator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    scan_p = sub.add_parser("scan", help="Run AST complexity & security quality gate on Python code")
    scan_p.add_argument("target", type=Path)
    scan_p.add_argument("--max-cc", type=int, default=12)
    scan_p.add_argument("--min-mi", type=float, default=35.0)
    scan_p.add_argument("--sarif", type=Path, help="Optional SARIF 2.1.0 output path")

    bva_p = sub.add_parser("bva", help="Generate Boundary Value Analysis & Robustness test points")
    bva_p.add_argument("--min", dest="min_val", type=int, required=True)
    bva_p.add_argument("--max", dest="max_val", type=int, required=True)

    pw_p = sub.add_parser("pairwise", help="Generate 2-way Pairwise test matrix from JSON spec")
    pw_p.add_argument("--spec", type=str, required=True, help='JSON e.g. \'{"os":["win","linux"],"db":["pg","mysql"]}\'')

    args = parser.parse_args()

    if args.cmd == "scan":
        metrics = analyze_directory(args.target)
        findings = scan_directory_security(args.target)
        report = evaluate_quality_gate(metrics, findings, max_cc=args.max_cc, min_mi=args.min_mi)
        if args.sarif:
            args.sarif.parent.mkdir(parents=True, exist_ok=True)
            args.sarif.write_text(json.dumps(to_sarif(findings), indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        sys.exit(0 if report["passed"] else 1)

    if args.cmd == "bva":
        print(json.dumps(generate_bva_cases(args.min_val, args.max_val, robust=True), indent=2))
        return

    if args.cmd == "pairwise":
        spec = json.loads(args.spec)
        print(json.dumps(generate_pairwise_matrix(spec), indent=2))


if __name__ == "__main__":
    main()
