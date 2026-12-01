"""Print a few CVEs that exercise each branch of the dashboard.

Run: python scripts/example_cves.py
"""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src import config
from src.lookup import load_dataset
from src.predict import Scorer

df = load_dataset()
scorer = Scorer.load()
snapshot = pd.Timestamp(config.snapshot_date())
cutoff = snapshot - pd.Timedelta(days=config.PREDICTION_WINDOW_DAYS)


def show(title: str, frame: pd.DataFrame, note: str) -> None:
    print(f"\n== {title} ==")
    print(f"   {note}")
    if frame.empty:
        print("   (none found)")
        return
    scored = scorer.score_records(frame.to_dict("records"),
                                  today=config.snapshot_date())
    for row, result in zip(frame.itertuples(), scored):
        print(f"   {row.cve_id:16s} {str(row.published)[:10]} "
              f"label={row.label} cvss={row.cvss_base} "
              f"p={result['probability']:.4f} band={result['band']:12s} "
              f"window={'in' if result['in_window'] else 'out'}"
              f"{' PROVISIONAL' if result['provisional'] else ''}")


FAMOUS = ["CVE-2024-3400", "CVE-2023-34362", "CVE-2022-22965",
          "CVE-2023-4966"]
show("Well-known KEV positives",
     df[df["cve_id"].isin(FAMOUS)],
     "exploited within 180 days; old, so the model reports out-of-window")

show("Recent, in-window, missing CVSS",
     df[(df["published"] >= cutoff) & (df["cvss_base"].isna())]
     .sort_values("published", ascending=False).head(2),
     "published inside the 180-day window, NVD not enriched yet")

show("Old, out-of-window",
     df[df["published"] < pd.Timestamp("2025-06-01")]
     .sort_values("published", ascending=False).head(2),
     "clearly outside the 180-day window; the model refuses a confident verdict")

sample = df[(df["published"] >= pd.Timestamp("2025-11-01")) &
            (df["published"] <= pd.Timestamp("2026-05-04"))].sample(
                min(1500, len(df)), random_state=1)
scored = scorer.score_records(sample.to_dict("records"),
                              today=config.snapshot_date())
top_ids = [r["cve_id"] for r in sorted(scored, key=lambda r: r["probability"],
                                       reverse=True)[:3]]
show("Top-ranked in the test period",
     df[df["cve_id"].isin(top_ids)],
     "highest scores during the test year (out of window relative to today)")
