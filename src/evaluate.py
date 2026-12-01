"""Metric set appropriate for a sub-1% positive rate.

ROC-AUC is computed but demoted to a footnote; PR-AUC, precision@k, recall@k,
Brier and ECE are the headline numbers.  k is always capped at the number of
positives so precision@k can never exceed what the test set can support.
"""
from __future__ import annotations

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score


def _safe_pr_auc(y: np.ndarray, s: np.ndarray) -> float:
    if len(np.unique(y)) < 2:
        return float("nan")
    return float(average_precision_score(y, s))


def pr_auc(y, s) -> float:
    return _safe_pr_auc(np.asarray(y), np.asarray(s))


def roc_auc(y, s) -> float:
    y = np.asarray(y)
    if len(np.unique(y)) < 2:
        return float("nan")
    return float(roc_auc_score(y, s))


def precision_at_k(y, s, k: int) -> float:
    y = np.asarray(y)
    s = np.asarray(s)
    k = int(min(max(k, 1), len(y)))
    idx = np.argsort(-s)[:k]
    return float(y[idx].mean())


def recall_at_k(y, s, k: int) -> float:
    y = np.asarray(y)
    s = np.asarray(s)
    total = int(y.sum())
    if total == 0:
        return float("nan")
    k = int(min(max(k, 1), len(y)))
    idx = np.argsort(-s)[:k]
    return float(y[idx].sum() / total)


def brier(y, p) -> float:
    y = np.asarray(y, dtype=float)
    p = np.asarray(p, dtype=float)
    return float(np.mean((p - y) ** 2))


def ece(y, p, bins: int = 10) -> float:
    y = np.asarray(y, dtype=float)
    p = np.asarray(p, dtype=float)
    edges = np.linspace(0.0, 1.0, bins + 1)
    total = 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        mask = (p >= lo) & (p < hi if hi < 1.0 else p <= hi)
        if mask.sum() == 0:
            continue
        conf = p[mask].mean()
        acc = y[mask].mean()
        total += mask.mean() * abs(acc - conf)
    return float(total)


def bootstrap_ci(y, s, metric_fn, rounds: int = 1000, seed: int = 42,
                 alpha: float = 0.05) -> tuple[float, float]:
    y = np.asarray(y)
    s = np.asarray(s)
    rng = np.random.default_rng(seed)
    values = []
    n = len(y)
    for _ in range(rounds):
        idx = rng.integers(0, n, n)
        if len(np.unique(y[idx])) < 2:
            continue
        values.append(metric_fn(y[idx], s[idx]))
    if not values:
        return (float("nan"), float("nan"))
    lo, hi = np.quantile(values, [alpha / 2, 1 - alpha / 2])
    return (float(lo), float(hi))


def evaluate_scores(y, s, k_abs=(50, 100, 250), k_pct=(0.05, 0.10, 0.20),
                    bootstrap_rounds: int = 1000, seed: int = 42) -> dict:
    y = np.asarray(y).astype(int)
    s = np.asarray(s, dtype=float)
    n = len(y)
    n_pos = int(y.sum())

    out = {
        "n": n,
        "positives": n_pos,
        "positive_rate": round(n_pos / n, 6) if n else 0.0,
        "pr_auc": pr_auc(y, s),
        "roc_auc": roc_auc(y, s),
        "brier": brier(y, s),
        "ece": ece(y, s),
    }
    out["pr_auc_ci"] = bootstrap_ci(y, s, pr_auc, bootstrap_rounds, seed)

    for k in k_abs:
        k_eff = int(min(k, n_pos)) if n_pos > 0 else 0
        if k_eff <= 0:
            continue
        out[f"precision@{k}"] = precision_at_k(y, s, k_eff)
        out[f"recall@{k}"] = recall_at_k(y, s, k_eff)
        out[f"k@{k}_effective"] = k_eff
        out[f"precision@{k}_ci"] = bootstrap_ci(
            y, s, lambda yy, ss, kk=k_eff: precision_at_k(yy, ss, kk),
            bootstrap_rounds, seed,
        )

    for pct in k_pct:
        k_eff = int(max(1, round(n * pct)))
        label = f"top{int(pct * 100)}pct"
        out[f"precision_{label}"] = precision_at_k(y, s, k_eff)
        out[f"recall_{label}"] = recall_at_k(y, s, k_eff)
        out[f"k_{label}_effective"] = k_eff
    return out
