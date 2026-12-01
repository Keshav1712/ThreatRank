"""Training, calibration and decision-band selection."""
from __future__ import annotations

from dataclasses import dataclass

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression

from . import config


@dataclass
class Calibrators:
    platt: LogisticRegression
    isotonic: IsotonicRegression

    def predict(self, raw: np.ndarray, method: str = "platt") -> np.ndarray:
        raw = np.asarray(raw, dtype=float).reshape(-1, 1)
        if method == "isotonic":
            return self.isotonic.predict(raw.ravel())
        return self.platt.predict_proba(raw)[:, 1]


def train_lgbm(X, y, X_val, y_val, cat_idx, params=None, rounds=None, early_stop=None):
    params = dict(config.LGBM_PARAMS if params is None else params)
    pos = int(np.sum(y))
    neg = int(len(y) - pos)
    # Respect an explicit override (used by the tuning script).
    if "scale_pos_weight" not in params:
        params["scale_pos_weight"] = max(1.0, neg / max(pos, 1))
    rounds = config.LGBM_ROUNDS if rounds is None else rounds
    early_stop = config.LGBM_EARLY_STOP if early_stop is None else early_stop

    train_set = lgb.Dataset(X, label=y, categorical_feature=cat_idx, free_raw_data=False)
    if X_val is None or y_val is None or X_val.shape[0] == 0:
        return lgb.train(params, train_set, num_boost_round=rounds,
                         callbacks=[lgb.log_evaluation(0)])

    val_set = lgb.Dataset(X_val, label=y_val, reference=train_set,
                          categorical_feature=cat_idx, free_raw_data=False)
    booster = lgb.train(
        params,
        train_set,
        num_boost_round=rounds,
        valid_sets=[val_set],
        callbacks=[lgb.early_stopping(early_stop, verbose=False),
                   lgb.log_evaluation(0)],
    )
    return booster


def fit_calibrators(booster, X_val, y_val) -> Calibrators:
    raw = booster.predict(X_val, raw_score=True)
    platt = LogisticRegression(max_iter=1000)
    platt.fit(raw.reshape(-1, 1), y_val)
    iso = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
    iso.fit(raw, y_val)
    return Calibrators(platt=platt, isotonic=iso)


def raw_scores(booster, X) -> np.ndarray:
    return booster.predict(X, raw_score=True)


def calibrated(booster, cal: Calibrators, X, method: str = "platt") -> np.ndarray:
    return cal.predict(raw_scores(booster, X), method=method)


def train_logistic(X_lr, y):
    model = LogisticRegression(class_weight="balanced", max_iter=3000, C=1.0)
    model.fit(X_lr, y)
    return model


def choose_threshold(probs: np.ndarray, y: np.ndarray, target_precision: float,
                     min_support: int = 20) -> float:
    """Highest-coverage threshold whose prefix precision still meets target."""
    order = np.argsort(-probs)
    p = probs[order]
    yy = y[order]
    cum_tp = np.cumsum(yy)
    cum_n = np.arange(1, len(yy) + 1)
    precision = cum_tp / cum_n
    ok = (precision >= target_precision) & (cum_tp >= min_support)
    idx = np.where(ok)[0]
    if len(idx) == 0:
        return float(np.quantile(probs, 0.995))
    return float(p[idx[-1]])


def choose_bands(probs: np.ndarray, y: np.ndarray,
                 targets: dict | None = None) -> dict:
    """Pick red/amber cut-offs.

    Prefer precision-targeted thresholds.  When the validation slice cannot
    support the target (few positives, weak model), fall back to capacity
    bands - top 1% red, top 5% amber - and say so explicitly rather than
    returning two identical thresholds.
    """
    targets = config.BAND_TARGETS if targets is None else targets
    red = choose_threshold(probs, y, targets["red"])
    amber = choose_threshold(probs, y, targets["amber"])
    method = "precision_target"
    if not (amber < red):
        method = "quantile_fallback"
        red = float(np.quantile(probs, 0.99))
        amber = float(np.quantile(probs, 0.95))
    if not (amber < red):
        red = float(np.quantile(probs, 0.999))
        amber = float(np.quantile(probs, 0.99))
    return {"red": red, "amber": amber, "targets": dict(targets),
            "method": method}


def apply_bands(prob: float, bands: dict) -> str:
    if prob >= bands["red"]:
        return "red"
    if prob >= bands["amber"]:
        return "amber"
    return "green"
