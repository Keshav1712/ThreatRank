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
        band = apply_bands(prob, self.bands)
        verdict = {"red": "Fix this first", "amber": "Monitor", "green": "Low risk"}[band]
        if provisional:
            verdict += " (provisional — NVD data incomplete)"
        return verdict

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
            results.append({
                "cve_id": record.get("cve_id"),
                "probability": round(prob, 4),
                "band": apply_bands(prob, self.bands) if in_window else "out_of_window",
                "in_window": in_window,
                "days_since_publish": days_since,
                "provisional": provisional,
                "verdict": self._verdict(prob, in_window, provisional),
                "reasons": (reasons_from_shap(shap_all[i], self.feature_names)
                            if shap_all is not None else []),
            })
        return results

    def score_record(self, record: dict, today: date | None = None) -> dict:
        return self.score_records([record], today=today, explain=True)[0]
