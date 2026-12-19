"""A small, deterministic Isolation Forest in pure Python (plan C013).

Liu, Ting and Zhou (2008): random axis-aligned splits isolate unusual points in fewer steps. The
anomaly score is ``2 ** (-E[h(x)] / c(psi))``; higher means more unusual. Trees are plain nested
lists so a model serializes to JSON (never pickle) and can be checksummed and reviewed.

Internal node: ``[feature_index, threshold, left, right, lo, hi]`` where ``lo..hi`` is the range of that
feature in the node's sample. Leaf: ``[size]``.

One documented change from the paper ("range-aware scoring"): a point that falls outside a node's sample
range by more than ``range_margin`` of that range stops there. Plain Isolation Forest cannot isolate a point
beyond the training range any faster than the most extreme training point, so a 120-port sweep scores like
an ordinary busy minute. With the margin, far-out points get short paths, which is the intent of the method.
"""

from __future__ import annotations

import math
import random

EULER = 0.5772156649015329


def c(n: int) -> float:
    """Average path length of an unsuccessful BST search over n points."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + EULER) - 2.0 * (n - 1) / n


def _grow(rows: list[list[float]], depth: int, limit: int, rnd: random.Random) -> list:
    if depth >= limit or len(rows) <= 1:
        return [len(rows)]
    dims = len(rows[0])
    candidates = []
    for f in range(dims):
        lo = min(r[f] for r in rows)
        hi = max(r[f] for r in rows)
        if hi > lo:
            candidates.append((f, lo, hi))
    if not candidates:
        return [len(rows)]
    f, lo, hi = candidates[rnd.randrange(len(candidates))]
    threshold = rnd.uniform(lo, hi)
    left = [r for r in rows if r[f] < threshold]
    right = [r for r in rows if r[f] >= threshold]
    return [f, threshold, _grow(left, depth + 1, limit, rnd), _grow(right, depth + 1, limit, rnd), lo, hi]


def fit(rows: list[list[float]], *, n_trees: int = 100, sample_size: int = 256, seed: int = 27,
        range_margin: float | None = 0.5) -> dict:
    if len(rows) < 16:
        raise ValueError("need at least 16 training rows")
    if len({len(r) for r in rows}) != 1:
        raise ValueError("all rows need the same number of features")
    rnd = random.Random(seed)
    psi = min(sample_size, len(rows))
    limit = math.ceil(math.log2(psi))
    trees = []
    for _ in range(n_trees):
        sample = rnd.sample(rows, psi)
        trees.append(_grow(sample, 0, limit, rnd))
    return {"algorithm": "isolation_forest", "dims": len(rows[0]), "n_trees": n_trees, "sample_size": psi, "seed": seed,
            "height_limit": limit, "range_margin": range_margin, "trees": trees}


def _path(x: list[float], node: list, margin: float | None = None) -> float:
    depth = 0
    while len(node) == 6:
        f, threshold, left, right, lo, hi = node
        if margin is not None:
            slack = (hi - lo) * margin
            if x[f] < lo - slack or x[f] > hi + slack:
                return depth + 1.0
        node = left if x[f] < threshold else right
        depth += 1
    return depth + c(node[0])


def score(forest: dict, x: list[float]) -> float:
    """Anomaly score in (0, 1]; about 0.5 is ordinary, close to 1 is easy to isolate."""
    if len(x) != forest.get("dims", len(x)):
        raise ValueError("feature vector has the wrong length for this forest")
    margin = forest.get("range_margin")
    mean = sum(_path(x, t, margin) for t in forest["trees"]) / len(forest["trees"])
    return 2.0 ** (-mean / c(forest["sample_size"]))
