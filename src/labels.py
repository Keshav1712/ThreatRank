"""Fixed-horizon label construction and cohort filtering.

The label answers a *dated* question: "was this CVE added to CISA KEV within
N days of its NVD publication date?"  That removes the censoring trap where
older CVEs look riskier only because they have had more time to be caught.

Two further corrections live here:

* left-truncation - KEV only exists from Nov 2021, so the cohort starts 2022.
* observation buffer - a CVE needs ``N + buffer`` days of follow-up before it
  can be called a negative, because KEV ``dateAdded`` lags real exploitation.
"""
from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pandas as pd


def load_kev(path: str | Path) -> pd.DataFrame:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    rows = payload.get("vulnerabilities", payload)
    df = pd.DataFrame(
        [
            {
                "cve_id": r.get("cveID"),
                "kev_date_added": r.get("dateAdded"),
                "kev_vendor": r.get("vendorProject"),
                "kev_product": r.get("product"),
                "kev_name": r.get("vulnerabilityName"),
                "kev_ransomware": r.get("knownRansomwareCampaignUse"),
            }
            for r in rows
        ]
    )
    df["kev_date_added"] = pd.to_datetime(
        df["kev_date_added"], errors="coerce", utc=True
    ).dt.tz_convert(None)
    return df


def add_labels(
    df: pd.DataFrame,
    kev: pd.DataFrame,
    snapshot: date,
    horizon: int,
    buffer_days: int,
    cohort_start: date,
) -> pd.DataFrame:
    """Return a filtered frame with ``days_to_kev``, ``label`` and ``eligible``."""
    out = df.copy()
    out["published"] = pd.to_datetime(out["published"], errors="coerce", utc=True).dt.tz_convert(None)
    out = out[out["published"].notna()]
    out = out[out["published"].dt.date >= cohort_start]
    # Rejected CVEs are not vulnerabilities at all.
    out = out[~out["vuln_status"].fillna("").isin(["Rejected"])]

    kev_map = kev.drop_duplicates("cve_id").set_index("cve_id")["kev_date_added"]
    out["kev_date_added"] = out["cve_id"].map(kev_map)
    days = (out["kev_date_added"] - out["published"]).dt.days
    # A KEV entry dated before publication is a data artefact; clamp to day 0.
    out["days_to_kev"] = days.clip(lower=0)
    out["label"] = (
        out["days_to_kev"].notna() & (out["days_to_kev"] <= horizon)
    ).astype(int)

    out["follow_up_days"] = (pd.Timestamp(snapshot) - out["published"]).dt.days
    out["eligible"] = out["follow_up_days"] >= (horizon + buffer_days)
    return out


def label_summary(df: pd.DataFrame) -> dict:
    eligible = df[df["eligible"]]
    return {
        "rows_all": int(len(df)),
        "rows_eligible": int(len(eligible)),
        "positives_all": int(df["label"].sum()),
        "positives_eligible": int(eligible["label"].sum()),
        "positive_rate_eligible": round(float(eligible["label"].mean()), 5) if len(eligible) else 0.0,
    }
