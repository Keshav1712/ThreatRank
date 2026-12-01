import numpy as np

from src.evaluate import (bootstrap_ci, ece, precision_at_k, pr_auc,
                          recall_at_k)
from src.train import choose_threshold


def test_precision_at_k_capped_by_length():
    y = np.array([1, 0, 1, 0])
    s = np.array([0.9, 0.8, 0.7, 0.6])
    assert precision_at_k(y, s, 100) == 0.5  # k capped at len(y)


def test_precision_and_recall_at_k():
    y = np.array([1, 1, 0, 0])
    s = np.array([0.9, 0.8, 0.7, 0.6])
    assert precision_at_k(y, s, 2) == 1.0
    assert recall_at_k(y, s, 2) == 1.0
    assert precision_at_k(y, s, 4) == 0.5


def test_pr_auc_perfect_ranking():
    y = np.array([0, 0, 1, 1])
    s = np.array([0.1, 0.2, 0.8, 0.9])
    assert pr_auc(y, s) == 1.0


def test_pr_auc_single_class_is_nan():
    assert np.isnan(pr_auc(np.zeros(5), np.linspace(0, 1, 5)))


def test_ece_bounds():
    y = np.array([0, 1, 0, 1])
    p = np.array([0.0, 1.0, 0.0, 1.0])
    assert ece(y, p) == 0.0
    assert 0.0 <= ece(y, np.array([0.5, 0.5, 0.5, 0.5])) <= 1.0


def test_bootstrap_ci_is_ordered():
    rng = np.random.default_rng(0)
    y = rng.integers(0, 2, 400)
    s = np.clip(y * 0.5 + rng.random(400) * 0.5, 0, 1)
    lo, hi = bootstrap_ci(y, s, pr_auc, rounds=100, seed=1)
    assert lo <= hi


def test_threshold_meets_target_precision():
    y = np.array([1, 1, 1, 0, 0, 0, 0, 0])
    s = np.array([0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2])
    threshold = choose_threshold(s, y, target_precision=0.9, min_support=2)
    selected = y[s >= threshold]
    assert selected.mean() >= 0.9
