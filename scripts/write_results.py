"""Render reports/*.csv into reports/RESULTS.md and refresh README results.

Run after scripts/train_model.py:
    python scripts/write_results.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# Windows consoles default to cp1252; the report uses '->' arrows.
try:
    sys.stdout.reconfigure(encoding="utf-8")
except (AttributeError, OSError):
    pass

from src import config  # noqa: E402


def md_table(df: pd.DataFrame, floatfmt: str = "{:.4f}") -> str:
    cols = list(df.columns)
    lines = ["| " + " | ".join(cols) + " |",
             "|" + "|".join(["---"] * len(cols)) + "|"]
    for _, row in df.iterrows():
        cells = []
        for col in cols:
            value = row[col]
            if isinstance(value, float):
                cells.append("" if pd.isna(value) else floatfmt.format(value))
            else:
                cells.append(str(value))
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def read_csv(name: str) -> pd.DataFrame | None:
    path = config.REPORTS_DIR / name
    if not path.exists() or path.stat().st_size == 0:
        return None
    try:
        return pd.read_csv(path)
    except pd.errors.EmptyDataError:
        return None


def kev_lag_section() -> str:
    path = config.PROCESSED_DIR / "cve_dataset.parquet"
    if not path.exists():
        return ""
    df = pd.read_parquet(path, columns=["label", "days_to_kev"])
    pos = df[df["label"] == 1]["days_to_kev"].dropna()
    if pos.empty:
        return ""
    q = pos.quantile([0.25, 0.5, 0.75, 0.9]).round(1)
    within = {d: float((pos <= d).mean()) for d in (30, 90, 180)}
    return (
        "## Finding 3 - KEV reporting lag\n\n"
        f"Among labelled positives, days from NVD publication to KEV `dateAdded`: "
        f"median **{q.loc[0.5]:.0f}**, p75 **{q.loc[0.75]:.0f}**, p90 **{q.loc[0.9]:.0f}**.\n"
        f"Share added within 30/90/180 days: "
        f"**{within[30]:.0%} / {within[90]:.0%} / {within[180]:.0%}**.\n\n"
        "This is why a CVE needs a 30-day observation buffer before it can be "
        "called a negative.\n"
    )


def enrichment_section() -> str:
    path = config.REPORTS_DIR / "dataset_manifest.json"
    if not path.exists():
        return ""
    manifest = json.loads(path.read_text(encoding="utf-8"))
    enrichment = manifest.get("enrichment", {})
    if not enrichment:
        return ""
    rows = [{"window": k, **v} for k, v in enrichment.items()]
    return (
        "## Finding 2 - NVD enrichment backlog\n\n"
        + md_table(pd.DataFrame(rows), "{:.2f}")
        + "\n\nRecent CVEs are much more likely to be missing CVSS and CPE data. "
        "The model keeps them (`cvss_missing` indicator, provisional flag) "
        "rather than dropping the newest, most operationally relevant rows.\n"
    )


def main() -> None:
    meta_path = config.MODELS_DIR / "model_meta.json"
    if not meta_path.exists():
        raise SystemExit("train the model first")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    metrics = meta.get("metrics", {})
    bands = json.loads((config.MODELS_DIR / "decision_bands.json").read_text(encoding="utf-8"))

    parts = ["# Results\n",
             f"Snapshot **{meta.get('snapshot')}** · label horizon **{meta.get('horizon_days')} days** · "
             f"test window **{meta.get('windows', {}).get('test_start')} → "
             f"{meta.get('windows', {}).get('test_end')}**.\n",
             "## Headline\n",
             f"- Test rows: **{metrics.get('n', 0):,}**",
             f"- Test positives: **{metrics.get('positives', 0):,}** "
             f"({metrics.get('positive_rate', 0) * 100:.2f}%)",
             f"- **PR-AUC: {metrics.get('pr_auc', float('nan')):.4f}** "
             f"(95% CI {metrics.get('pr_auc_ci', ['?', '?'])[0]:.4f}–"
             f"{metrics.get('pr_auc_ci', ['?', '?'])[1]:.4f})",
             f"- Brier: {metrics.get('brier', float('nan')):.4f} · ECE: {metrics.get('ece', float('nan')):.4f}",
             f"- ROC-AUC (footnote only): {metrics.get('roc_auc', float('nan')):.4f}",
             f"- Decision bands: red ≥ {bands['red']:.3f}, amber ≥ {bands['amber']:.3f} "
             f"({bands.get('method', 'precision_target').replace('_', ' ')})\n"]

    eval_table = read_csv("eval_table.csv")
    if eval_table is not None:
        parts += ["## Model vs baselines\n", md_table(eval_table), ""]

    calib = read_csv("calibration_comparison.csv")
    if calib is not None:
        parts += ["## Calibration\n", md_table(calib), ""]

    ablation = read_csv("leakage_ablation.csv")
    if ablation is not None:
        parts += ["## Finding 1 - leakage ablation\n",
                  "Adding reference-count / exploit-link features (which only exist "
                  "*after* exploitation is known) inflates test PR-AUC:\n",
                  md_table(ablation), ""]

    lovo = read_csv("lovo.csv")
    if lovo is not None and len(lovo):
        parts += ["## Vendor generalisation (leave-one-vendor-out)\n",
                  md_table(lovo), ""]

    slices = read_csv("bias_slices.csv")
    if slices is not None and len(slices):
        top = slices.sort_values("positives", ascending=False).head(12)
        parts += ["## Bias slices (top by positives)\n", md_table(top), ""]

    parts += [kev_lag_section(), enrichment_section()]

    text = "\n".join(parts)
    (config.REPORTS_DIR / "RESULTS.md").write_text(text, encoding="utf-8")

    # Refresh the README block between the markers.
    readme_path = ROOT / "README.md"
    if readme_path.exists():
        readme = readme_path.read_text(encoding="utf-8")
        summary = (
            f"Snapshot **{meta.get('snapshot')}**, {metrics.get('positives', 0)} test positives.\n\n"
            f"| metric | value |\n|---|---|\n"
            f"| PR-AUC | **{metrics.get('pr_auc', float('nan')):.4f}** "
            f"(95% CI {metrics.get('pr_auc_ci', ['?', '?'])[0]:.4f}–"
            f"{metrics.get('pr_auc_ci', ['?', '?'])[1]:.4f}) |\n"
            f"| Brier | {metrics.get('brier', float('nan')):.4f} |\n"
            f"| ECE | {metrics.get('ece', float('nan')):.4f} |\n\n"
            f"Full tables, ablations and bias slices: [`reports/RESULTS.md`](reports/RESULTS.md).\n"
        )
        readme = re.sub(r"<!-- RESULTS:START -->.*?<!-- RESULTS:END -->",
                        f"<!-- RESULTS:START -->\n{summary}\n<!-- RESULTS:END -->",
                        readme, flags=re.S)
        readme_path.write_text(readme, encoding="utf-8")

    print(text)


if __name__ == "__main__":
    main()
