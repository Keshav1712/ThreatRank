"""Inference: score a CVE record with the frozen model and scope rules."""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd

from . import config
from .explain import contributions, reasons_from_shap
from .features import FeatureBuilder
from .train import Calibrators, apply_bands

OUT_OF_WINDOW = "Outside prediction window — not a supported use case for this model"

# Band labels deliberately describe KEV probability, not severity.  A CVSS 9.8
# CVE can have a low KEV probability; calling that "low risk" conflates two
# different questions and is the single most misleading thing the UI can say.
BAND_LABELS = {
    "red": "High KEV probability",
    "amber": "Elevated KEV probability",
    "green": "Low KEV probability",
    "out_of_window": "Out of window",
}
BAND_MEANINGS = {
    "red": "Top ~1% of modeled KEV probability — review first.",
    "amber": "Top ~5% of modeled KEV probability — queue for review.",
    "green": "Below the review threshold. This is not a severity rating.",
    "out_of_window": "Older than 180 days; the model is not supported here.",
}


def verdict_for(band: str, provisional: bool = False) -> str:
    """One-line label for a band, shared by the model, API, and dashboard."""
    if band == "out_of_window":
        return OUT_OF_WINDOW
    verdict = {
        "red": "High KEV probability — fix first",
        "amber": "Elevated KEV probability — monitor",
        "green": "Low KEV probability — not a severity rating",
    }.get(band, str(band))
    if provisional:
        verdict += " (provisional — no CVSS yet)"
    return verdict


def severity_from_cvss(cvss) -> str | None:
    """CVSS v3 qualitative rating, or ``None`` when the score is missing."""
    if cvss is None:
        return None
    try:
        if pd.isna(cvss):
            return None
        value = float(cvss)
    except (TypeError, ValueError):
        return None
    if value >= 9.0:
        return "critical"
    if value >= 7.0:
        return "high"
    if value >= 4.0:
        return "medium"
    if value > 0:
        return "low"
    return "none"


def parse_published(values):
    """Parse a Series of NVD/CVE.org timestamps without format inference.

    NVD sometimes returns ``2026-11-30T12:00:00.000`` (no ``Z``) while CVE.org
    returns ``2026-12-01T19:09:50.674Z``.  Letting pandas infer one format from
    the first value silently turns the other format into ``NaT``, which then
    marks a same-day CVE as out of window.
    """
    return pd.to_datetime(values, format="ISO8601", utc=True, errors="coerce")


def days_since_publication(today: date, published) -> int | None:
    """Whole calendar days between publication and ``today``.

    Comparing a midnight ``today`` timestamp with an afternoon publication
    timestamp gives ``-1`` for a CVE published earlier the same day, which would
    wrongly mark every same-day CVE as out of window.
    """
    pub = pd.to_datetime(published, errors="coerce", utc=True)
    if pd.isna(pub):
        return None
    return (today - pub.date()).days


@dataclass
class Scorer:
    booster: lgb.Booster
    calibrators: Calibrators
    builder: FeatureBuilder
    feature_names: list
    cat_idx: list
    bands: dict
    meta: dict

    @classmethod
    def load(cls, model_dir: str | Path = config.MODELS_DIR) -> "Scorer":
        model_dir = Path(model_dir)
        booster = lgb.Booster(model_file=str(model_dir / "lightgbm.txt"))
        calibrators = joblib.load(model_dir / "calibrators.joblib")
        builder = FeatureBuilder.load(model_dir / "feature_builder.joblib")
        meta = json.loads((model_dir / "model_meta.json").read_text(encoding="utf-8"))
        bands = json.loads((model_dir / "decision_bands.json").read_text(encoding="utf-8"))
        return cls(booster, calibrators, builder,
                   meta["feature_names"], meta["cat_idx"], bands, meta)

    # ------------------------------------------------------------------
    def _predict(self, df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        X, _, _ = self.builder.transform(df)
        raw = self.booster.predict(X, raw_score=True)
        return X, self.calibrators.predict(raw, method="platt")

    def _verdict(self, prob: float, in_window: bool, provisional: bool) -> str:
        if not in_window:
            return OUT_OF_WINDOW
        return verdict_for(apply_bands(prob, self.bands), provisional)

    @staticmethod
    def assess(record: dict, band: str, in_window: bool,
               provisional: bool) -> dict:
        """Separate severity and data quality from the KEV prediction.

        The model answers one question: probability of KEV entry.  It does not
        answer "how bad is this bug".  These fields let the UI show both without
        pretending they are the same number.
        """
        raw_cvss = record.get("cvss_base")
        try:
            cvss = None if raw_cvss is None or pd.isna(raw_cvss) else float(raw_cvss)
        except (TypeError, ValueError):
            cvss = None
        severity = severity_from_cvss(cvss)

        def _missing(value) -> bool:
            if value is None:
                return True
            try:
                return bool(pd.isna(value))
            except (TypeError, ValueError):
                return False

        cwe = record.get("cwe")
        vendor = record.get("vendor")
        try:
            cpe_count = int(record.get("cpe_count") or 0)
        except (TypeError, ValueError):
            cpe_count = 0

        missing = []
        if cvss is None:
            missing.append("CVSS")
        if _missing(cwe) or not cwe:
            missing.append("CWE")
        if _missing(vendor) or not vendor:
            missing.append("vendor")
        if cpe_count == 0:
            missing.append("CPE/product mapping")

        if not missing:
            completeness, confidence = "complete", "high"
        elif cvss is None:
            completeness, confidence = "minimal", "low"
        elif cpe_count == 0:
            completeness, confidence = "partial", "low"
        else:
            completeness, confidence = "partial", "medium"

        warnings = []
        if not in_window:
            warnings.append({
                "code": "out_of_window",
                "message": ("Older than 180 days. The score is shown for reference "
                            "only and is not a supported ranking."),
            })
        if severity in ("high", "critical") and band == "green" and in_window:
            warnings.append({
                "code": "high_severity_low_kev",
                "message": (f"CVSS {cvss:.1f} {severity} severity, but low modeled "
                            "KEV probability. This model predicts exploitation, not "
                            "severity — review manually if you run this product."),
            })
        if cpe_count == 0 and in_window:
            warnings.append({
                "code": "no_cpe",
                "message": ("No CPE/product mapping yet. NVD enrichment is likely "
                            "incomplete, so the score is low-confidence."),
            })
        if provisional:
            warnings.append({
                "code": "no_cvss",
                "message": "No CVSS score yet. The score is provisional.",
            })

        return {
            "cvss_base": cvss,
            "severity": severity,
            "data_completeness": completeness,
            "confidence": confidence,
            "band_label": BAND_LABELS.get(band, band),
            "warnings": warnings,
        }

    def score_records(self, records: list[dict], today: date | None = None,
                      explain: bool = False) -> list[dict]:
        """Score many records.

        ``explain`` is opt-in: TreeSHAP for tens of thousands of rows would
        allocate a (n_rows x n_features) matrix and take minutes, so batch
        ranking skips it and only the single-CVE path asks for reasons.
        """
        today = today or date.today()
        df = pd.DataFrame(records)
        X, probs = self._predict(df)
        published = parse_published(
            df["published"] if "published" in df else pd.Series([pd.NaT] * len(df))
        )

        shap_all = None
        if explain and 0 < len(records) <= 200:
            shap_all = contributions(self.booster, X)

        results = []
        for i, record in enumerate(records):
            prob = float(probs[i])
            pub = published.iloc[i] if len(published) else pd.NaT
            days_since = days_since_publication(today, pub) if pd.notna(pub) else None
            if days_since is not None and days_since < 0:
                # NVD clock skew can put a publication a few minutes after the
                # run timestamp; do not drop a brand-new CVE as out of window.
                days_since = 0
            in_window = (days_since is not None and
                         0 <= days_since <= config.PREDICTION_WINDOW_DAYS)
            provisional = bool(pd.isna(record.get("cvss_base")))
            band = apply_bands(prob, self.bands) if in_window else "out_of_window"
            assessment = self.assess(record, band, in_window, provisional)
            results.append({
                "cve_id": record.get("cve_id"),
                "probability": round(prob, 4),
                "band": band,
                "in_window": in_window,
                "days_since_publish": days_since,
                "provisional": provisional,
                "verdict": self._verdict(prob, in_window, provisional),
                **assessment,
                "reasons": (reasons_from_shap(shap_all[i], self.feature_names)
                            if shap_all is not None else []),
            })
        return results

    def score_record(self, record: dict, today: date | None = None) -> dict:
        return self.score_records([record], today=today, explain=True)[0]
