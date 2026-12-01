from datetime import date

import pandas as pd
import pytest

from src.labels import add_labels, label_summary


def make_frame(published, status="Analyzed"):
    return pd.DataFrame({
        "cve_id": [f"CVE-2023-{i:04d}" for i in range(len(published))],
        "published": pd.to_datetime(published),
        "vuln_status": status if isinstance(status, list) else [status] * len(published),
        "description": ["x" * 50] * len(published),
        "vendor": ["v"] * len(published),
        "product": ["p"] * len(published),
    })


def test_positive_only_inside_horizon():
    frame = make_frame(["2023-01-01", "2023-01-01", "2023-01-01"])
    kev = pd.DataFrame({
        "cve_id": ["CVE-2023-0000", "CVE-2023-0001"],
        "kev_date_added": pd.to_datetime(["2023-06-01", "2023-09-01"]),  # 151d, 243d
    })
    out = add_labels(frame, kev, date(2026, 1, 1), horizon=180, buffer_days=30,
                     cohort_start=date(2022, 1, 1))
    assert out["label"].tolist() == [1, 0, 0]
    assert out["days_to_kev"].iloc[0] == 151
    assert out["days_to_kev"].iloc[1] == 243


def test_cohort_and_rejected_filtered():
    frame = make_frame(["2021-12-31", "2022-01-01", "2023-01-01"],
                       status=["Analyzed", "Rejected", "Analyzed"])
    kev = pd.DataFrame({"cve_id": [], "kev_date_added": pd.to_datetime([])})
    out = add_labels(frame, kev, date(2026, 1, 1), 180, 30, date(2022, 1, 1))
    assert len(out) == 1
    assert out["cve_id"].iloc[0] == "CVE-2023-0002"


def test_observation_buffer_marks_ineligible():
    frame = make_frame(["2023-01-01", "2025-12-01"])
    kev = pd.DataFrame({"cve_id": [], "kev_date_added": pd.to_datetime([])})
    out = add_labels(frame, kev, date(2026, 1, 1), 180, 30, date(2022, 1, 1))
    # 2023 row has >210 days of follow-up; 2025-12-01 has 31 days.
    assert out["eligible"].tolist() == [True, False]


def test_kev_before_publication_is_clamped():
    frame = make_frame(["2023-01-10"])
    kev = pd.DataFrame({"cve_id": ["CVE-2023-0000"],
                        "kev_date_added": pd.to_datetime(["2023-01-01"])})
    out = add_labels(frame, kev, date(2026, 1, 1), 180, 30, date(2022, 1, 1))
    assert out["days_to_kev"].iloc[0] == 0
    assert out["label"].iloc[0] == 1


def test_label_summary_counts():
    frame = make_frame(["2023-01-01", "2023-01-01"])
    kev = pd.DataFrame({"cve_id": ["CVE-2023-0000"],
                        "kev_date_added": pd.to_datetime(["2023-02-01"])})
    out = add_labels(frame, kev, date(2026, 1, 1), 180, 30, date(2022, 1, 1))
    summary = label_summary(out)
    assert summary["rows_eligible"] == 2
    assert summary["positives_eligible"] == 1
    assert summary["positive_rate_eligible"] == pytest.approx(0.5)
