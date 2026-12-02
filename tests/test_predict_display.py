"""Display-layer tests: KEV probability must not be presented as severity."""
from __future__ import annotations

from src.predict import Scorer, severity_from_cvss, verdict_for


def test_severity_thresholds():
    assert severity_from_cvss(9.8) == "critical"
    assert severity_from_cvss(9.0) == "critical"
    assert severity_from_cvss(8.9) == "high"
    assert severity_from_cvss(7.0) == "high"
    assert severity_from_cvss(4.0) == "medium"
    assert severity_from_cvss(0.1) == "low"
    assert severity_from_cvss(None) is None
    assert severity_from_cvss(float("nan")) is None


def test_green_band_is_kev_probability_not_risk():
    verdict = verdict_for("green")
    assert "KEV probability" in verdict
    assert "Low risk" not in verdict
    assert "severity rating" in verdict


def test_critical_green_row_gets_manual_review_flag():
    record = {
        "cvss_base": 9.8,
        "cwe": "CWE-798",
        "vendor": None,
        "cpe_count": 0,
    }
    assessment = Scorer.assess(record, "green", in_window=True, provisional=False)
    codes = {w["code"] for w in assessment["warnings"]}
    assert "high_severity_low_kev" in codes
    assert "no_cpe" in codes
    assert assessment["severity"] == "critical"
    assert assessment["confidence"] == "low"
    assert assessment["band_label"] == "Low KEV probability"


def test_complete_record_has_no_warning():
    record = {
        "cvss_base": 7.5,
        "cwe": "CWE-79",
        "vendor": "acme",
        "cpe_count": 3,
    }
    assessment = Scorer.assess(record, "amber", in_window=True, provisional=False)
    assert assessment["warnings"] == []
    assert assessment["confidence"] == "high"
    assert assessment["data_completeness"] == "complete"
