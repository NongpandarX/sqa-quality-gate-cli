# SQA Quality Gate CLI

A zero-dependency **DevSecOps & Software Quality Assurance CLI** for the AI-assisted coding era: combines Python **AST Cyclomatic Complexity & Maintainability Index** analysis, **Static Security & Secret Scanning**, **Boundary Value Analysis (BVA) & 2-Way Pairwise Combinatorial Test Generation**, and **SARIF 2.1.0** output for GitHub Code Scanning.

## Features

- **Static Code Metrics (AST):** McCabe Cyclomatic Complexity, SLOC, and Maintainability Index (`0–100`) per function.
- **Security Scanner:** Flags `eval`/`exec`, `pickle.loads`, `subprocess(..., shell=True)`, weak hashing (`md5`/`sha1`), and hardcoded tokens/credentials.
- **Automated Test Case Design:**
  - Boundary Value Analysis & Robustness (`min-1, min, min+1, nominal, max-1, max, max+1`)
  - Greedy 2-Way **Pairwise Combinatorial Matrix** covering 100% of value pairs in a fraction of full Cartesian tests
- **CI Quality Gate + SARIF 2.1.0:** Non-zero exit code on threshold breach and GitHub-compatible SARIF export.

## Quick Start

```bash
# Run unit tests
python -m unittest discover -s tests -v

# Scan a Python codebase against complexity & security gates
python cli.py scan src --max-cc 12

# Generate BVA / Robustness test points
python cli.py bva --min 1 --max 100

# Generate a Pairwise test matrix
python cli.py pairwise --spec '{"browser":["Chrome","Firefox"],"os":["Windows","Linux"],"db":["PostgreSQL","MySQL"]}'
```
