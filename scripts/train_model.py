"""Train, calibrate, evaluate and persist the CVE exploitability model.

Run:  python scripts/train_model.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import precision_recall_curve

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src import config  # noqa: E402
from src.evaluate import (bootstrap_ci, evaluate_scores, pr_auc,  # noqa: E402
                          precision_at_k)
from src.experiments import (ablation_row, bias_table, fit_predict,  # noqa: E402
                             lovo_table)
from src.fetch import fetch_epss_for  # noqa: E402
from src.split import assign_split, compute_windows  # noqa: E402
from src.train import (apply_bands, calibrated, choose_bands,  # noqa: E402
                       raw_scores, train_logistic)


def load_epss(date_str: str) -> pd.DataFrame:
    path = fetch_epss_for(date_str)
    df = pd.read_csv(path, comment="#")
    df = df.rename(columns={"cve": "cve_id", "epss": "epss"})
    df["epss"] = pd.to_numeric(df["epss"], errors="coerce")
    return df[["cve_id", "epss"]].dropna()


def plot_pr(y, s, path):
    p, r, _ = precision_recall_curve(y, s)
    fig, ax = plt.subplots(figsize=(5, 4))
    ax.plot(r, p, lw=2)
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Test precision-recall")
    ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_calibration(y, p, path, bins=10):
    edges = np.linspace(0, 1, bins + 1)
    xs, ys = [], []
    for lo, hi in zip(edges[:-1], edges[1:]):
        mask = (p >= lo) & (p < hi if hi < 1 else p <= hi)
        if mask.sum():
            xs.append(p[mask].mean())
            ys.append(y[mask].mean())
    fig, ax = plt.subplots(figsize=(4.5, 4.5))
    ax.plot([0, 1], [0, 1], "--", color="grey", label="perfect")
    ax.plot(xs, ys, "o-", label="model")
    ax.set_xlabel("Predicted probability")
    ax.set_ylabel("Observed exploit rate")
    ax.set_title("Calibration")
    ax.legend()
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def main() -> None:
    snapshot = config.snapshot_date()
    df = pd.read_parquet(config.PROCESSED_DIR / "cve_dataset.parquet")
    df = df[df["eligible"]].copy()

    windows = compute_windows(snapshot, config.HORIZON_DAYS,
                              config.OBSERVATION_BUFFER_DAYS,
                              config.EMBARGO_DAYS, config.TEST_WINDOW_DAYS,
                              config.VAL_WINDOW_DAYS)
    df["split"] = assign_split(df, windows)
    # Reset indices: bias_table indexes numpy arrays positionally.
    train = df[df["split"] == "train"].reset_index(drop=True)
    val = df[df["split"] == "val"].reset_index(drop=True)
    test = df[df["split"] == "test"].reset_index(drop=True)

    print(f"[windows] {windows.as_dict()}")
    for name, part in (("train", train), ("val", val), ("test", test)):
        print(f"[{name}] rows={len(part):,} positives={int(part['label'].sum()):,} "
              f"rate={part['label'].mean():.4f}")

    if len(train) == 0 or len(test) == 0:
        raise SystemExit("empty train/test split - check snapshot and windows")

    # ---- main model ---------------------------------------------------
    print("[fit] main model ...", flush=True)
    main_res = fit_predict(train, val, test)
    y_test = test["label"].to_numpy()
    prob = main_res["prob"]
    metrics = evaluate_scores(y_test, prob)
    print(f"[model] PR-AUC={metrics['pr_auc']:.4f} "
          f"positives={metrics['positives']}")

    # ---- calibration comparison --------------------------------------
    raw = raw_scores(main_res["booster"], main_res["builder"].transform(test)[0])
    prob_iso = main_res["calibrators"].predict(raw, method="isotonic")
    calib_table = pd.DataFrame([
        {"method": "platt", "pr_auc": pr_auc(y_test, prob),
         "brier": float(np.mean((prob - y_test) ** 2))},
        {"method": "isotonic", "pr_auc": pr_auc(y_test, prob_iso),
         "brier": float(np.mean((prob_iso - y_test) ** 2))},
    ])

    # ---- decision bands ----------------------------------------------
    val_prob = calibrated(main_res["booster"], main_res["calibrators"],
                          main_res["builder"].transform(val)[0])
    bands = choose_bands(val_prob, val["label"].to_numpy())
    print(f"[bands] {bands}")

    pred_pos = prob >= bands["red"]
    tp = int(((pred_pos == 1) & (y_test == 1)).sum())
    fp = int(((pred_pos == 1) & (y_test == 0)).sum())
    fn = int(((pred_pos == 0) & (y_test == 1)).sum())
    band_metrics = {
        "threshold": bands["red"],
        "precision": tp / max(tp + fp, 1),
        "recall": tp / max(tp + fn, 1),
        "tp": tp, "fp": fp, "fn": fn,
    }

    # ---- baselines ----------------------------------------------------
    rows = [{"model": "lightgbm_platt", **{k: metrics[k] for k in
             ("pr_auc", "roc_auc", "brier", "ece", "n", "positives")}}]

    cvss = pd.to_numeric(test["cvss_base"], errors="coerce").fillna(0).to_numpy()
    rows.append({"model": "cvss_score_as_ranker", "pr_auc": pr_auc(y_test, cvss),
                 "n": len(test), "positives": int(y_test.sum())})
    for thr in (7.0, 9.0):
        mask = cvss >= thr
        tp = int(((mask) & (y_test == 1)).sum())
        fp = int(((mask) & (y_test == 0)).sum())
        fn = int(((~mask) & (y_test == 1)).sum())
        rows.append({"model": f"cvss>={thr:g}",
                     "precision": tp / max(tp + fp, 1),
                     "recall": tp / max(tp + fn, 1),
                     "f1": 2 * tp / max(2 * tp + fp + fn, 1),
                     "n": len(test), "positives": int(y_test.sum())})

    rng = np.random.default_rng(config.SEED)
    rows.append({"model": "random", "pr_auc": pr_auc(y_test, rng.random(len(test))),
                 "n": len(test), "positives": int(y_test.sum())})

    # logistic-regression baseline
    X_tr_lr = main_res["builder"].transform_lr(train)
    X_te_lr = main_res["builder"].transform_lr(test)
    lr = train_logistic(X_tr_lr, train["label"].to_numpy())
    lr_prob = lr.predict_proba(X_te_lr)[:, 1]
    rows.append({"model": "logistic_regression",
                 "pr_auc": pr_auc(y_test, lr_prob),
                 "brier": float(np.mean((lr_prob - y_test) ** 2)),
                 "n": len(test), "positives": int(y_test.sum())})

    # EPSS-at-cutoff baseline
    try:
        epss = load_epss(windows.test_end.isoformat())
        merged = test[["cve_id", "label"]].merge(epss, on="cve_id", how="inner")
        if len(merged) and merged["label"].sum() > 0:
            rows.append({"model": f"epss_at_{windows.test_end.isoformat()}",
                         "pr_auc": pr_auc(merged["label"].to_numpy(),
                                          merged["epss"].to_numpy()),
                         "n": int(len(merged)),
                         "positives": int(merged["label"].sum()),
                         "coverage": round(len(merged) / len(test), 4)})
    except Exception as exc:  # noqa: BLE001
        print(f"[warn] EPSS baseline failed: {exc}")

    eval_table = pd.DataFrame(rows)
    eval_table.to_csv(config.REPORTS_DIR / "eval_table.csv", index=False)
    calib_table.to_csv(config.REPORTS_DIR / "calibration_comparison.csv", index=False)

    # ---- bias slices ---------------------------------------------------
    slices = []
    for col in ("vendor", "cwe"):
        table = bias_table(test, y_test, prob, col)
        if len(table):
            table.insert(0, "slice", col)
            slices.append(table)
    if slices:
        pd.concat(slices).to_csv(config.REPORTS_DIR / "bias_slices.csv", index=False)

    # ---- ablations -----------------------------------------------------
    ablations = [ablation_row("main", main_res, test)]
    print("[fit] ablation: with reference features (leak) ...", flush=True)
    leak = fit_predict(train, val, test,
                       extra_numeric=("reference_count", "has_exploit_ref"))
    ablations.append(ablation_row("with_reference_features(LEAK)", leak, test))
    print("[fit] ablation: without vendor/product ...", flush=True)
    no_vendor = fit_predict(train, val, test, drop_cats=("vendor", "product"))
    ablations.append(ablation_row("no_vendor_features", no_vendor, test))
    pd.DataFrame(ablations).to_csv(config.REPORTS_DIR / "leakage_ablation.csv", index=False)

    # ---- leave-one-vendor-out -----------------------------------------
    try:
        print("[fit] leave-one-vendor-out ...", flush=True)
        lovo = lovo_table(train, val, test)
        if len(lovo):
            lovo.to_csv(config.REPORTS_DIR / "lovo.csv", index=False)
        else:
            print("[warn] LOVO not estimable: no vendor met the positivity/rows floor")
    except Exception as exc:  # noqa: BLE001
        print(f"[warn] LOVO failed: {exc}")

    # ---- plots ---------------------------------------------------------
    plot_pr(y_test, prob, config.REPORTS_DIR / "pr_curve.png")
    plot_calibration(y_test, prob, config.REPORTS_DIR / "calibration.png")

    # ---- persist -------------------------------------------------------
    main_res["booster"].save_model(str(config.MODELS_DIR / "lightgbm.txt"))
    joblib.dump(main_res["calibrators"], config.MODELS_DIR / "calibrators.joblib")
    main_res["builder"].save(config.MODELS_DIR / "feature_builder.joblib")
    (config.MODELS_DIR / "decision_bands.json").write_text(
        json.dumps(bands, indent=2), encoding="utf-8")
    meta = {
        "snapshot": snapshot.isoformat(),
        "windows": windows.as_dict(),
        "horizon_days": config.HORIZON_DAYS,
        "prediction_window_days": config.PREDICTION_WINDOW_DAYS,
        "feature_names": main_res["feature_names"],
        "cat_idx": main_res["cat_idx"],
        "n_features": len(main_res["feature_names"]),
        "train_rows": int(len(train)),
        "val_rows": int(len(val)),
        "test_rows": int(len(test)),
        "test_positives": int(y_test.sum()),
        "metrics": metrics,
        "band_metrics": band_metrics,
    }
    (config.MODELS_DIR / "model_meta.json").write_text(
        json.dumps(meta, indent=2, default=str), encoding="utf-8")

    print(json.dumps({"pr_auc": metrics["pr_auc"],
                      "precision@100": metrics.get("precision@100"),
                      "bands": bands, "band_metrics": band_metrics}, indent=2))
    print("[done] models/ + reports/")


if __name__ == "__main__":
    main()
