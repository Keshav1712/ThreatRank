"""Reusable experiment helpers: fit/predict, bias slices, ablations, LOVO."""
from __future__ import annotations

import numpy as np
import pandas as pd

from . import config
from .evaluate import precision_at_k, pr_auc
from .features import FeatureBuilder
from .train import calibrated, fit_calibrators, train_lgbm


def fit_predict(train: pd.DataFrame, val: pd.DataFrame, test: pd.DataFrame,
                extra_numeric=(), drop_cats=(), params=None) -> dict:
    if len(train) == 0:
        raise ValueError("empty training frame")
    builder = FeatureBuilder(extra_numeric=tuple(extra_numeric),
                             drop_cats=tuple(drop_cats))
    builder.fit(train)
    X_tr, names, cat_idx = builder.transform(train)
    X_val, _, _ = builder.transform(val)
    X_te, _, _ = builder.transform(test)

    if len(val) == 0 or val["label"].nunique() < 2:
        booster = train_lgbm(X_tr, train["label"].to_numpy(), None, None,
                             cat_idx, params=params, rounds=300)
        cal = fit_calibrators(booster, X_tr, train["label"].to_numpy())
    else:
        booster = train_lgbm(X_tr, train["label"].to_numpy(),
                             X_val, val["label"].to_numpy(), cat_idx, params=params)
        cal = fit_calibrators(booster, X_val, val["label"].to_numpy())

    prob = (calibrated(booster, cal, X_te) if len(test)
            else np.empty(0, dtype=float))
    return {
        "builder": builder, "booster": booster, "calibrators": cal,
        "prob": prob, "feature_names": names, "cat_idx": cat_idx,
    }


def bias_table(df: pd.DataFrame, y, scores, group_col: str,
               min_rows: int = 30) -> pd.DataFrame:
    y = np.asarray(y)
    scores = np.asarray(scores)
    rows = []
    for group, idx in df.groupby(group_col).groups.items():
        idx = np.asarray(list(idx))
        if len(idx) < min_rows:
            continue
        yy, ss = y[idx], scores[idx]
        pos = int(yy.sum())
        rows.append({
            "group": str(group),
            "n": int(len(idx)),
            "positives": pos,
            "pr_auc": pr_auc(yy, ss) if 0 < pos < len(yy) else None,
            "precision_top10pct": precision_at_k(yy, ss, max(1, int(len(yy) * 0.10))),
        })
    out = pd.DataFrame(rows)
    if len(out):
        out = out.sort_values(["positives", "n"], ascending=False)
    return out


def lovo_table(train: pd.DataFrame, val: pd.DataFrame, test: pd.DataFrame,
               min_positives: int = config.LOVO_MIN_POSITIVES,
               min_rows: int = config.LOVO_MIN_ROWS,
               max_vendors: int = 3) -> pd.DataFrame:
    """Leave-one-vendor-out with an explicit positivity/rows floor.

    The TF-IDF vectoriser is shared with the full model for speed; this is a
    documented approximation (noted in the report), while the booster itself
    is retrained without the held-out vendor's rows.
    """
    candidates = (
        test.groupby("vendor")["label"].agg(["sum", "count"])
        .rename(columns={"sum": "positives", "count": "rows"})
        .query("positives >= @min_positives and rows >= @min_rows")
        .sort_values("positives", ascending=False)
        .head(max_vendors)
    )
    rows = []
    for vendor in candidates.index:
        held = test[test["vendor"] == vendor]
        rest_train = train[train["vendor"] != vendor]
        if rest_train["label"].sum() < min_positives:
            continue
        res = fit_predict(rest_train, val, held)
        yy = held["label"].to_numpy()
        rows.append({
            "vendor": vendor,
            "test_rows": int(len(held)),
            "test_positives": int(yy.sum()),
            "train_positives_remaining": int(rest_train["label"].sum()),
            "pr_auc": pr_auc(yy, res["prob"]),
            "precision_top10pct": precision_at_k(yy, res["prob"], max(1, int(len(yy) * 0.10))),
        })
    return pd.DataFrame(rows)


def ablation_row(name: str, result: dict, test: pd.DataFrame) -> dict:
    yy = test["label"].to_numpy()
    return {
        "experiment": name,
        "n": int(len(yy)),
        "positives": int(yy.sum()),
        "pr_auc": pr_auc(yy, result["prob"]),
        "precision_top10pct": precision_at_k(yy, result["prob"], max(1, int(len(yy) * 0.10))),
    }
