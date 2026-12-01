from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
import pytest

from src import live
from src.cveorg import delta_new_ids, parse_cveorg
from src.predict import days_since_publication, parse_published

UTC = timezone.utc
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


def test_windows_without_state_use_lookback():
    start, end, mod_start, mod_end = live.compute_windows(
        {}, NOW, lookback_days=7, refresh_days=2)
    assert end == NOW and mod_end == NOW
    assert start == NOW - timedelta(days=7)
    assert mod_start == NOW - timedelta(days=2)


def test_windows_resume_with_overlap_and_clamp():
    state = {"last_pub_end": "2026-12-01T00:00:00Z"}
    start, end, _, _ = live.compute_windows(state, NOW, lookback_days=7)
    assert start == datetime(2026, 11, 30, 18, 0, tzinfo=UTC)

    old = {"last_pub_end": "2020-01-01T00:00:00Z"}
    start, end, _, _ = live.compute_windows(old, NOW, lookback_days=7)
    assert start == NOW - timedelta(days=live.config.LIVE_MAX_LOOKBACK_DAYS)


def test_parse_epss_text_keeps_score_date_and_uppercases():
    text = (
        "#model_version:v2025.03.14,score_date:2026-12-01T00:00:00+0000\n"
        "cve,epss,percentile\n"
        "cve-2024-0001,0.10,0.90\n"
        "CVE-2024-0002,0.20,0.80\n"
    )
    frame, score_date = live.parse_epss_text(text)
    assert score_date == "2026-12-01T00:00:00+0000"
    assert frame["cve"].tolist() == ["CVE-2024-0001", "CVE-2024-0002"]
    assert frame["epss"].iloc[0] == pytest.approx(0.10)


def test_attach_epss_matches_case_insensitively_and_leaves_missing():
    frame, _ = live.parse_epss_text(
        "cve,epss,percentile\nCVE-2024-0001,0.10,0.90\n")
    records = [{"cve_id": "cve-2024-0001"}, {"cve_id": "CVE-2099-9999"}]
    live.attach_epss(records, frame, "2026-12-01")
    assert records[0]["epss"] == pytest.approx(0.10)
    assert records[0]["epss_percentile"] == pytest.approx(0.90)
    assert records[1]["epss"] is None
    assert records[0]["epss_date"] == "2026-12-01"


def test_normalise_prefers_richer_record_and_drops_rejected():
    thin = {"cve_id": "CVE-2026-0001", "published": "2026-11-30T00:00:00Z",
            "vuln_status": "Awaiting Analysis", "description": "x"}
    rich = dict(thin, cvss_base=9.8, vendor="acme", product="widget",
                cwe="CWE-120", cpe_count=2,
                last_modified="2026-12-01T00:00:00Z")
    rejected = {"cve_id": "CVE-2026-0002",
                "published": "2026-11-30T00:00:00Z",
                "vuln_status": "Rejected", "description": "x"}
    no_pub = {"cve_id": "CVE-2026-0003", "vuln_status": "Received"}
    rows = live.normalise_records([thin, rich, rejected, no_pub])
    assert len(rows) == 1
    assert rows[0]["cvss_base"] == 9.8


def test_input_hash_is_stable_and_sensitive():
    record = {"cve_id": "CVE-2026-0001", "description": "a bug",
              "cvss_base": 7.5, "vendor": "acme"}
    assert live.input_hash(record) == live.input_hash(dict(record))
    changed = dict(record, cvss_base=9.8)
    assert live.input_hash(record) != live.input_hash(changed)


def test_append_new_predictions_is_immutable(tmp_path: Path):
    path = tmp_path / "predictions.jsonl"
    first = {"cve_id": "CVE-2026-0001", "model_version": "m1",
             "probability": 0.2}
    second = {"cve_id": "CVE-2026-0001", "model_version": "m1",
              "probability": 0.9}
    assert len(live.append_new_predictions([first], path)) == 1
    assert len(live.append_new_predictions([second], path)) == 0
    rows = live.read_jsonl(path)
    assert len(rows) == 1
    assert rows[0]["probability"] == pytest.approx(0.2)


def test_upsert_latest_preserves_first_score_and_origin(tmp_path: Path):
    path = tmp_path / "latest.jsonl"
    t1 = datetime(2026, 11, 1, tzinfo=UTC)
    t2 = datetime(2026, 11, 2, tzinfo=UTC)
    live.upsert_latest([{"cve_id": "CVE-2026-0001", "probability": 0.2,
                         "origin": "live"}], path, scored_at=t1)
    live.upsert_latest([{"cve_id": "CVE-2026-0001", "probability": 0.4,
                         "origin": "backfill"}], path, scored_at=t2)
    row = live.read_jsonl(path)[0]
    assert row["probability"] == pytest.approx(0.4)
    assert row["first_probability"] == pytest.approx(0.2)
    assert row["origin"] == "live"
    assert row["revisions"] == 1


def test_reconcile_statuses():
    kev = {
        "CVE-2026-0001": {"date_added": "2026-06-10"},
        "CVE-2026-0004": {"date_added": "2025-12-01"},
    }
    today = date(2026, 12, 2)
    cases = {
        "CVE-2026-0001": ("positive", "2026-06-01T00:00:00Z"),
        "CVE-2026-0002": ("negative", "2025-01-01T00:00:00Z"),
        "CVE-2026-0003": ("pending", "2026-11-01T00:00:00Z"),
        "CVE-2026-0004": ("negative", "2025-01-01T00:00:00Z"),
    }
    for cve, (expected, published) in cases.items():
        row = live.reconcile_record(
            {"cve_id": cve, "published": published, "probability": 0.5},
            kev, today)
        assert row["status"] == expected, (cve, row)


def test_reconcile_ledger_writes_and_counts(tmp_path: Path):
    predictions = [
        {"cve_id": "CVE-2026-0001", "published": "2026-06-01T00:00:00Z",
         "probability": 0.9, "status": None},
        {"cve_id": "CVE-2026-0002", "published": "2026-11-01T00:00:00Z",
         "probability": 0.1},
    ]
    path = tmp_path / "reconciled.jsonl"
    rows, summary = live.reconcile_ledger(
        predictions, {"CVE-2026-0001": {"date_added": "2026-06-10"}},
        today=date(2026, 12, 2), path=path)
    assert path.exists()
    assert summary["counts"] == {"positive": 1, "pending": 1}
    assert rows[0]["status"] == "positive"
    assert rows[0]["days_to_kev"] == 9


def test_evaluate_prospective_does_not_count_pending_as_negative():
    rows = [
        {"status": "pending", "probability": 0.9, "epss": 0.5},
        {"status": "pending", "probability": 0.1, "epss": 0.1},
    ]
    report = live.evaluate_prospective(rows, today=date(2026, 12, 2),
                                       bootstrap_rounds=10)
    assert report["matured"] == 0
    assert report["pending"] == 2
    assert report["groups"] == {}
    assert "Not yet" not in report["note"]  # note is stable; MD has the message


def test_evaluate_prospective_metrics_and_epss_comparison():
    rows = [
        {"status": "positive", "probability": 0.8, "epss": 0.7,
         "origin": "live"},
        {"status": "negative", "probability": 0.2, "epss": 0.1,
         "origin": "live"},
        {"status": "pending", "probability": 0.5, "epss": 0.4,
         "origin": "live"},
    ]
    report = live.evaluate_prospective(rows, today=date(2026, 12, 2),
                                       bootstrap_rounds=10)
    assert report["matured"] == 1 + 1
    group = report["groups"]["all"]
    assert group["n"] == 2
    assert group["positives"] == 1
    assert group["pr_auc"] == pytest.approx(1.0)
    assert group["epss_comparison"]["epss"]["pr_auc"] == pytest.approx(1.0)


def test_model_version_stable_and_sensitive(tmp_path: Path):
    for name, text in [("lightgbm.txt", "model"),
                       ("model_meta.json", "{}"),
                       ("decision_bands.json", "{}")]:
        (tmp_path / name).write_text(text, encoding="utf-8")
    first = live.model_version({"snapshot": "2026-11-30"}, tmp_path)
    assert first == live.model_version({"snapshot": "2026-11-30"}, tmp_path)
    (tmp_path / "lightgbm.txt").write_text("changed", encoding="utf-8")
    assert first != live.model_version({"snapshot": "2026-11-30"}, tmp_path)


def test_state_roundtrip(tmp_path: Path):
    path = tmp_path / "state.json"
    live.save_state({"last_pub_end": "2026-12-01T00:00:00Z", "n": 3}, path)
    assert live.load_state(path)["n"] == 3


def test_origin_classification():
    now = NOW
    assert live.origin_for({"published": "2026-12-01T00:00:00Z"},
                           "live", now) == "live"
    assert live.origin_for({"published": "2026-10-01T00:00:00Z"},
                           "live", now) == "late"
    assert live.origin_for({"published": "2026-10-01T00:00:00Z"},
                           "backfill", now) == "backfill"


def test_same_day_publication_is_in_window():
    today = date(2026, 12, 2)
    # Published at 18:00 UTC on the same calendar day.
    assert days_since_publication(today, "2026-12-02T18:00:00Z") == 0
    assert days_since_publication(today, "2026-12-01T23:59:00Z") == 1
    assert days_since_publication(today, None) is None


def test_mixed_nvd_and_cveorg_timestamps_parse():
    """NVD (no Z) and CVE.org (Z) timestamps in one Series must all parse."""
    parsed = parse_published(pd.Series([
        "2026-11-30T12:00:00.000",
        "2026-12-01T19:09:50.674Z",
    ]))
    assert parsed.notna().all()
    assert days_since_publication(date(2026, 12, 1), parsed.iloc[1]) == 0


def test_cveorg_delta_uses_only_new_and_dedupes():
    delta = {
        "new": [
            {"cveId": "CVE-2026-0001"},
            {"cveId": "cve-2026-0001"},
            {"cveId": "not-a-cve"},
            {"cveId": "CVE-2026-0002"},
        ],
        "updated": [{"cveId": "CVE-2026-0003"}],
    }
    assert delta_new_ids(delta) == ["CVE-2026-0001", "CVE-2026-0002"]


def test_parse_cveorg_v31_record():
    payload = {
        "cveMetadata": {
            "cveId": "CVE-2026-12345",
            "state": "PUBLISHED",
            "datePublished": "2026-11-20T10:00:00.000Z",
            "dateUpdated": "2026-11-21T10:00:00.000Z",
        },
        "containers": {"cna": {
            "descriptions": [{"lang": "en",
                              "value": "Buffer overflow in Acme Widget."}],
            "affected": [{"vendor": "acme", "product": "widget"}],
            "problemTypes": [{"descriptions": [
                {"lang": "en", "description": "CWE-120", "type": "CWE"}]}],
            "metrics": [{"cvssV3_1": {
                "baseScore": 9.8,
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }}],
            "references": [{"url": "https://example.test",
                            "tags": ["exploit"]}],
        }},
    }
    row = parse_cveorg(payload)
    assert row is not None
    assert row["cve_id"] == "CVE-2026-12345"
    assert row["cvss_base"] == 9.8
    assert row["cvss_av"] == "network"
    assert row["cvss_pr"] == "none"
    assert row["cvss_scope"] == "unchanged"
    assert row["cvss_c"] == "high"
    assert row["cwe"] == "CWE-120"
    assert row["vendor"] == "acme"
    assert row["has_exploit_ref"] == 1
    assert row["cpe_count"] == 0
    assert row["source"] == "cve.org"


def test_parse_cveorg_v4_record():
    payload = {
        "cveMetadata": {"cveId": "CVE-2026-54321", "state": "PUBLISHED",
                        "datePublished": "2026-11-20T10:00:00.000Z"},
        "containers": {"cna": {
            "descriptions": [{"lang": "en", "value": "RCE"}],
            "metrics": [{"cvssV4_0": {
                "baseScore": 8.8,
                "vectorString": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/"
                                 "VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
            }}],
        }},
    }
    row = parse_cveorg(payload)
    assert row["cvss_av"] == "network"
    assert row["cvss_c"] == "high"
    assert row["cvss_scope"] == "unchanged"
