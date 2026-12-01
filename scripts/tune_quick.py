"""Quick hyperparameter probe on the real split (no ablations, no LOVO)."""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import rankdata

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src import config
from src.evaluate import pr_auc, precision_at_k
from src.features import FeatureBuilder
from src.split import assign_split, compute_windows
from src.train import (calibrated, fit_calibrators, train_lgbm,
                       train_logistic)

df = pd.read_parquet(config.PROCESSED_DIR / "cve_dataset.parquet")
df = df[df["eligible"]].reset_index(drop=True)
w = compute_windows(config.snapshot_date(), config.HORIZON_DAYS,
                    config.OBSERVATION_BUFFER_DAYS, config.EMBARGO_DAYS,
                    config.TEST_WINDOW_DAYS, config.VAL_WINDOW_DAYS)
df["split"] = assign_split(df, w)
train = df[df.split == "train"].reset_index(drop=True)
val = df[df.split == "val"].reset_index(drop=True)
test = df[df.split == "test"].reset_index(drop=True)
print(f"train={len(train)}/{train.label.sum()} val={len(val)}/{val.label.sum()} "
      f"test={len(test)}/{test.label.sum()}", flush=True)

BASE = dict(objective="binary", learning_rate=0.03, num_threads=3,
            verbosity=-1, seed=config.SEED, max_bin=127)

CONFIGS = {
    "A_current": dict(objective="binary", metric="average_precision",
                      learning_rate=0.05, num_leaves=31, min_data_in_leaf=50,
                      max_bin=63, feature_fraction=0.7, bagging_fraction=0.8,
                      bagging_freq=1, num_threads=3, verbosity=-1,
                      seed=config.SEED),
    "B_small_nospw": dict(BASE, metric="auc", num_leaves=15,
                          min_data_in_leaf=20, feature_fraction=0.5,
                          scale_pos_weight=1.0),
    "C_tiny_nospw": dict(BASE, metric="auc", num_leaves=7,
                         min_data_in_leaf=30, feature_fraction=0.4,
                         lambda_l2=5.0, scale_pos_weight=1.0),
    "D_small_nospw_novendor": dict(BASE, metric="auc", num_leaves=15,
                                   min_data_in_leaf=20, feature_fraction=0.5,
                                   scale_pos_weight=1.0),
}


def evaluate(name, builder, params, rounds=1500, es=100):
    Xtr, names, cat = builder.transform(train)
    Xva, _, _ = builder.transform(val)
    Xte, _, _ = builder.transform(test)
    booster = train_lgbm(Xtr, train.label.values, Xva, val.label.values, cat,
                         params=params, rounds=rounds, early_stop=es)
    cal = fit_calibrators(booster, Xva, val.label.values)
    pv = calibrated(booster, cal, Xva)
    pt = calibrated(booster, cal, Xte)
    print(f"{name:28s} best_iter={booster.best_iteration:5d} "
          f"val={pr_auc(val.label.values, pv):.4f} "
          f"test={pr_auc(test.label.values, pt):.4f} "
          f"p@100={precision_at_k(test.label.values, pt, 100):.3f}", flush=True)
    return booster, pt


# full-feature builder
b_full = FeatureBuilder().fit(train)
print("full features:", b_full.transform(train)[0].shape, flush=True)
evaluate("A_current", b_full, CONFIGS["A_current"], rounds=1200, es=60)
_, pt_b = evaluate("B_small_nospw", b_full, CONFIGS["B_small_nospw"])
_, pt_c = evaluate("C_tiny_nospw", b_full, CONFIGS["C_tiny_nospw"])

# no-vendor builder
b_nv = FeatureBuilder(drop_cats=("vendor", "product")).fit(train)
print("no-vendor features:", b_nv.transform(train)[0].shape, flush=True)
_, pt_d = evaluate("D_novendor", b_nv, CONFIGS["D_small_nospw_novendor"])

# logistic + ensemble
Xtr_lr = b_full.transform_lr(train)
Xva_lr = b_full.transform_lr(val)
Xte_lr = b_full.transform_lr(test)
lr = train_logistic(Xtr_lr, train.label.values)
pv_lr = lr.predict_proba(Xva_lr)[:, 1]
pt_lr = lr.predict_proba(Xte_lr)[:, 1]
print(f"{'LR':28s} val={pr_auc(val.label.values, pv_lr):.4f} "
      f"test={pr_auc(test.label.values, pt_lr):.4f} "
      f"p@100={precision_at_k(test.label.values, pt_lr, 100):.3f}", flush=True)

for label, pt_lgb in (("B+LR", pt_b), ("C+LR", pt_c), ("D+LR", pt_d)):
    ens = 0.5 * rankdata(pt_lgb) / len(pt_lgb) + 0.5 * rankdata(pt_lr) / len(pt_lr)
    print(f"{label:28s} test={pr_auc(test.label.values, ens):.4f} "
          f"p@100={precision_at_k(test.label.values, ens, 100):.3f}", flush=True)
