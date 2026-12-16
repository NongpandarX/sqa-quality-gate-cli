"""AST & Regex Static Security Scanner for Dangerous Calls, Weak Crypto & Hardcoded Secrets."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

SECRET_PATTERNS = [
    (re.compile(r"(?i)(api_key|secret_key|password|token)\s*=\s*['\"][A-Za-z0-9_\-]{8,}['\"]"), "SEC001", "Possible hardcoded credential/secret"),
    (re.compile(r"\b(?:ghp|gho|sk|AKIA)[A-Za-z0-9_-]{12,}\b"), "SEC002", "Possible exposed API or cloud token"),
]


@dataclass(frozen=True)
class SecurityFinding:
    rule_id: str
    severity: str
    file: str
    lineno: int
    message: str


def _inspect_call_node(node: ast.Call, filename: str) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
        findings.append(
            SecurityFinding("SEC101", "high", filename, node.lineno, f"Unsafe dynamic execution via {node.func.id}()")
        )
        return findings

    if isinstance(node.func, ast.Attribute):
        attr = node.func.attr
        if attr in ("loads", "load") and isinstance(node.func.value, ast.Name) and node.func.value.id == "pickle":
            findings.append(SecurityFinding("SEC102", "high", filename, node.lineno, "Untrusted deserialization with pickle"))
        if attr in ("md5", "sha1"):
            findings.append(SecurityFinding("SEC103", "medium", filename, node.lineno, f"Weak cryptographic hash algorithm: {attr}"))
        findings.extend(_inspect_shell_true(node, filename))
    return findings


def _inspect_shell_true(node: ast.Call, filename: str) -> list[SecurityFinding]:
    for kw in node.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return [SecurityFinding("SEC104", "high", filename, node.lineno, "Command injection risk: shell=True in subprocess call")]
    return []


def _scan_secret_lines(source: str, filename: str) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        for pattern, rule_id, msg in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(SecurityFinding(rule_id, "high", filename, lineno, msg))
    return findings


def scan_python_security(source: str, filename: str = "<memory>") -> list[SecurityFinding]:
    """Inspects AST and lines for common high-risk security anti-patterns."""
    tree = ast.parse(source, filename=filename)
    findings: list[SecurityFinding] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            findings.extend(_inspect_call_node(node, filename))
    findings.extend(_scan_secret_lines(source, filename))
    return sorted(findings, key=lambda f: (f.file, f.lineno, f.rule_id))


def scan_directory_security(root: Path) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    for py_file in sorted(root.rglob("*.py")):
        findings.extend(scan_python_security(py_file.read_text(encoding="utf-8"), str(py_file)))
    return findings
