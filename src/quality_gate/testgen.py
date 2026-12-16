"""Automated SQA Test Design Generators: Boundary Value Analysis (BVA) & Pairwise Testing."""

from __future__ import annotations

from itertools import combinations, product

Pair = tuple[tuple[str, str], tuple[str, str]]


def generate_bva_cases(
    min_val: int,
    max_val: int,
    robust: bool = True,
) -> dict[str, list[int]]:
    """Generates standard BVA (5 values) or Robustness Testing (7 values) test points."""
    if min_val >= max_val:
        raise ValueError("min_val must be strictly less than max_val")
    nominal = (min_val + max_val) // 2
    valid = sorted({min_val, min_val + 1, nominal, max_val - 1, max_val})
    invalid = [min_val - 1, max_val + 1] if robust else []
    return {"valid": valid, "invalid": invalid, "all": sorted(valid + invalid)}


def _all_value_pairs(keys: list[str], parameters: dict[str, list[str]]) -> set[Pair]:
    pairs: set[Pair] = set()
    for k1, k2 in combinations(keys, 2):
        for v1, v2 in product(parameters[k1], parameters[k2]):
            pairs.add(((k1, v1), (k2, v2)))
    return pairs


def _pick_best_candidate(
    candidates: list[dict[str, str]],
    keys: list[str],
    uncovered: set[Pair],
) -> tuple[dict[str, str] | None, set[Pair]]:
    best_case = None
    best_covered: set[Pair] = set()
    key_pairs = list(combinations(keys, 2))
    for cand in candidates:
        covered = {((k1, cand[k1]), (k2, cand[k2])) for k1, k2 in key_pairs} & uncovered
        if len(covered) > len(best_covered):
            best_covered = covered
            best_case = cand
    return best_case, best_covered


def generate_pairwise_matrix(parameters: dict[str, list[str]]) -> list[dict[str, str]]:
    """Greedy 2-way combinatorial (Pairwise) test case generator.
    Covers 100% of parameter value pairs in far fewer tests than full Cartesian product.
    """
    keys = list(parameters.keys())
    if len(keys) < 2:
        return [{keys[0]: v} for v in parameters[keys[0]]] if keys else []

    uncovered = _all_value_pairs(keys, parameters)
    candidates = [dict(zip(keys, vals)) for vals in product(*(parameters[k] for k in keys))]
    selected: list[dict[str, str]] = []

    while uncovered:
        best_case, newly_covered = _pick_best_candidate(candidates, keys, uncovered)
        if best_case is None:
            break
        selected.append(best_case)
        uncovered -= newly_covered

    return selected
