"""Python AST Static Code Metrics: McCabe Cyclomatic Complexity & Maintainability Index."""

from __future__ import annotations

import ast
import math
from dataclasses import dataclass
from pathlib import Path

BRANCH_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.ExceptHandler,
    ast.With,
    ast.AsyncWith,
    ast.IfExp,
    ast.comprehension,
)


@dataclass(frozen=True)
class FunctionMetric:
    file: str
    name: str
    lineno: int
    sloc: int
    cyclomatic_complexity: int
    maintainability_index: float


def _function_complexity(node: ast.AST) -> int:
    cc = 1
    for child in ast.walk(node):
        if isinstance(child, BRANCH_NODES):
            cc += 1
        elif isinstance(child, ast.BoolOp):
            cc += max(0, len(child.values) - 1)
    return cc


def analyze_python_source(source: str, filename: str = "<memory>") -> list[FunctionMetric]:
    """Parses Python source into AST and computes complexity & maintainability per function."""
    tree = ast.parse(source, filename=filename)
    results: list[FunctionMetric] = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end_line = getattr(node, "end_lineno", node.lineno) or node.lineno
            sloc = max(1, end_line - node.lineno + 1)
            cc = _function_complexity(node)
            # Simplified Maintainability Index scaled to [0, 100]
            raw_mi = 171.0 - 5.2 * math.log(max(1, sloc * 4)) - 0.23 * cc - 16.2 * math.log(max(1, sloc))
            mi = round(max(0.0, min(100.0, raw_mi * 100.0 / 171.0)), 1)
            results.append(
                FunctionMetric(
                    file=filename,
                    name=node.name,
                    lineno=node.lineno,
                    sloc=sloc,
                    cyclomatic_complexity=cc,
                    maintainability_index=mi,
                )
            )
    return sorted(results, key=lambda m: (m.file, m.lineno))


def analyze_directory(root: Path) -> list[FunctionMetric]:
    metrics: list[FunctionMetric] = []
    for py_file in sorted(root.rglob("*.py")):
        source = py_file.read_text(encoding="utf-8")
        metrics.extend(analyze_python_source(source, str(py_file)))
    return metrics
