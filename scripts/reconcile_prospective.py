"""Reconcile stored predictions against the current CISA KEV catalog.

This does not fetch new CVEs and never changes a first prediction.  It is safe
to run after every ingestion run, or on its own (e.g. a daily schedule).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.live import (  # noqa: E402
    PREDICTIONS_PATH,
    PROSPECTIVE_JSON,
    PROSPECTIVE_MD,
    RECONCILED_PATH,
    annotate_latest,
    evaluate_prospective,
    fetch_kev,
    read_jsonl,
    reconcile_ledger,
    utcnow,
    write_prospective_report,
)


def main() -> int:
    predictions = read_jsonl(PREDICTIONS_PATH)
    if not predictions:
        print("[reconcile] no predictions yet; run scripts/update_cves.py first")
        return 0
    kev = fetch_kev()
    rows, summary = reconcile_ledger(predictions, kev, utcnow().date(),
                                     path=RECONCILED_PATH)
    annotate_latest(rows)
    report = evaluate_prospective(rows, today=utcnow().date())
    write_prospective_report(report, PROSPECTIVE_JSON, PROSPECTIVE_MD)
    print(json.dumps(summary, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
