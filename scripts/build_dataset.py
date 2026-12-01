"""Fetch feeds -> parse NVD -> build fixed-horizon labels -> save dataset.

Run:  python scripts/build_dataset.py
Env:  SNAPSHOT_DATE=YYYY-MM-DD (optional, defaults to today)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src import config  # noqa: E402
from src.features import audit_duplicates, dedupe_cves  # noqa: E402
from src.fetch import fetch_all_nvd, fetch_epss, fetch_kev  # noqa: E402
from src.labels import add_labels, label_summary, load_kev  # noqa: E402
from src.nvd_parse import parse_files  # noqa: E402


def enrichment_report(df: pd.DataFrame, snapshot) -> dict:
    out = {}
    for days in (7, 30):
        cutoff = pd.Timestamp(snapshot) - pd.Timedelta(days=days)
        recent = df[df["published"] >= cutoff]
        if len(recent):
            out[f"last_{days}d"] = {
                "rows": int(len(recent)),
                "cvss_missing_pct": round(float(recent["cvss_base"].isna().mean() * 100), 2),
                "cpe_missing_pct": round(float(recent["cpe_count"].fillna(0).eq(0).mean() * 100), 2),
            }
    return out


def write_label_definition(manifest: dict) -> None:
    text = f"""# Label definition

**Question the model answers:** will this CVE be added to CISA KEV within
**{manifest['horizon_days']} days** of its NVD publication date?

## Why not "is it in KEV today"

Labeling by current KEV membership confounds exploitation with time: a CVE
published in 2022 has had years to be caught, a CVE published last month has
had weeks. A model trained that way partly learns "old = risky" and collapses
on new CVEs. We use a fixed horizon instead, so every CVE is judged over the
same window.

## Cohort

* Start: **{manifest['cohort_start']}** (KEV only exists from Nov 2021, so
  earlier exploitation is unobservable - left-truncation).
* Eligibility: a CVE needs **{manifest['horizon_days']} + {manifest['observation_buffer_days']}**
  days of follow-up before it can be called a negative. The extra
  {manifest['observation_buffer_days']} days buffer for KEV's own reporting lag.
* Rejected CVEs are removed.

## Known limitations

1. **KEV reporting lag.** `dateAdded` reflects when CISA catalogued a CVE, not
   when it was first exploited, so labels are a conservative lower bound.
2. **KEV curation bias.** KEV skews toward popular vendors and high-profile
   bugs; per-vendor slices and a no-vendor ablation are reported to quantify
   how much the model leans on vendor fame.
3. **NVD enrichment delay.** Recent CVEs may lack CVSS/CPE; they are scored
   with a `cvss_missing` indicator and flagged provisional rather than dropped.

## Snapshot

* Snapshot date: **{manifest['snapshot']}**
* NVD records parsed: **{manifest['nvd_rows']:,}**
* KEV entries: **{manifest['kev_rows']:,}**
* Dataset rows: **{manifest['dataset_rows']:,}**
* Near-duplicate audit: **{manifest['dedupe_audit']['duplicate_rows']:,}** rows in
  **{manifest['dedupe_audit']['duplicate_groups']:,}** identical
  (description, vendor, product) groups. Collapsing is **disabled** because
  those groups contain **{manifest['dedupe_audit']['positives_in_duplicate_rows']}**
  positives and many are distinct CVEs from batch advisories.

## Label counts by horizon

```json
{json.dumps(manifest['label_summaries'], indent=2)}
```
"""
    (config.REPORTS_DIR / "label_definition.md").write_text(text, encoding="utf-8")


def main() -> None:
    snapshot = config.snapshot_date()
    print(f"[snapshot] {snapshot}")

    kev_path = fetch_kev(snapshot)
    nvd_paths = fetch_all_nvd(snapshot)
    epss_path = fetch_epss(snapshot)
    print(f"[fetch] kev={kev_path.name} nvd_files={len(nvd_paths)} epss={epss_path.name}")

    raw_path = config.INTERIM_DIR / "nvd_raw.parquet"
    if raw_path.exists() and "--reparse" not in sys.argv:
        nvd = pd.read_parquet(raw_path)
        print(f"[parse] reused {len(nvd):,} cached records (pass --reparse to rebuild)")
    else:
        rows = list(parse_files(nvd_paths))
        nvd = pd.DataFrame(rows)
        print(f"[parse] {len(nvd):,} CVE records")
        nvd.to_parquet(raw_path, index=False)

    kev = load_kev(kev_path)
    print(f"[kev] {len(kev):,} entries")

    labelled = add_labels(nvd, kev, snapshot, config.HORIZON_DAYS,
                          config.OBSERVATION_BUFFER_DAYS, config.COHORT_START)

    dedup_audit = audit_duplicates(labelled)
    (config.REPORTS_DIR / "dedup_audit.json").write_text(
        json.dumps(dedup_audit, indent=2), encoding="utf-8")
    print(f"[dedupe-audit] {dedup_audit}")

    if config.ENABLE_DEDUPE:
        labelled, removed = dedupe_cves(labelled)
    else:
        removed = 0
    print(f"[dedupe] enabled={config.ENABLE_DEDUPE} removed={removed:,} -> {len(labelled):,}")

    labelled.to_parquet(config.PROCESSED_DIR / "cve_dataset.parquet", index=False)

    summaries = {}
    horizons = sorted({config.SENSITIVITY_HORIZONS[0], config.HORIZON_DAYS,
                       config.SENSITIVITY_HORIZONS[1]})
    for horizon in horizons:
        frame = add_labels(nvd, kev, snapshot, horizon,
                           config.OBSERVATION_BUFFER_DAYS, config.COHORT_START)
        summaries[str(horizon)] = label_summary(frame)

    manifest = {
        "snapshot": snapshot.isoformat(),
        "cohort_start": config.COHORT_START.isoformat(),
        "horizon_days": config.HORIZON_DAYS,
        "observation_buffer_days": config.OBSERVATION_BUFFER_DAYS,
        "nvd_files": [p.name for p in nvd_paths],
        "nvd_rows": int(len(nvd)),
        "kev_rows": int(len(kev)),
        "dedupe_enabled": bool(config.ENABLE_DEDUPE),
        "dedupe_removed": int(removed),
        "dedupe_audit": dedup_audit,
        "dataset_rows": int(len(labelled)),
        "label_summaries": summaries,
        "enrichment": enrichment_report(labelled, snapshot),
    }
    (config.REPORTS_DIR / "dataset_manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8")
    write_label_definition(manifest)

    print(json.dumps(manifest["label_summaries"], indent=2))
    print(json.dumps(manifest["enrichment"], indent=2))
    print("[done] data/processed/cve_dataset.parquet")


if __name__ == "__main__":
    main()
