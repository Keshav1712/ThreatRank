"""Scheduled entry point: ingest new CVEs, score, reconcile KEV outcomes.

Examples
--------
Live run (the scheduler calls this):
    python scripts/update_cves.py

First run / manual catch-up:
    python scripts/update_cves.py --lookback-days 14

Historical backfill (never advances the live cursor, marked ``backfill``):
    python scripts/update_cves.py --backfill-days 120

Preview without writing anything:
    python scripts/update_cves.py --lookback-days 2 --dry-run

Environment:
    NVD_API_KEY      optional; raises the NVD rate limit from 5 to 50 req/30s
    LOOKBACK_DAYS    fallback for --lookback-days
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src import config  # noqa: E402
from src.live import run_update  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lookback-days", type=int, default=None,
                        help="publication window when no state exists")
    parser.add_argument("--backfill-days", type=int, default=None,
                        help="one-off historical backfill (max 120 days); "
                             "does not advance state")
    parser.add_argument("--refresh-days", type=int,
                        default=config.LIVE_REFRESH_DAYS,
                        help="lastModified window (reserved for bulk refresh)")
    parser.add_argument("--max-records", type=int,
                        default=config.LIVE_MAX_RECORDS)
    parser.add_argument("--max-refresh", type=int, default=20,
                        help="provisional CVEs to re-check for NVD enrichment")
    parser.add_argument("--no-epss", action="store_true",
                        help="do not download/capture EPSS")
    parser.add_argument("--no-reconcile", action="store_true",
                        help="skip KEV reconciliation")
    parser.add_argument("--no-refresh", action="store_true",
                        help="skip re-checking provisional CVEs")
    parser.add_argument("--no-cveorg", action="store_true",
                        help="skip the CVE.org early-discovery delta")
    parser.add_argument("--max-cveorg", type=int,
                        default=config.LIVE_CVEORG_MAX,
                        help="max CVE.org records to fetch per run")
    parser.add_argument("--dry-run", action="store_true",
                        help="fetch and score but write nothing")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.backfill_days is not None:
        mode = "backfill"
        lookback = args.backfill_days
        advance_state = False
        refresh = False
    else:
        mode = "live"
        lookback = (args.lookback_days if args.lookback_days is not None
                    else int(os.environ.get("LOOKBACK_DAYS",
                                            config.LIVE_LOOKBACK_DAYS)))
        advance_state = True
        refresh = not args.no_refresh

    try:
        summary = run_update(
            lookback_days=lookback,
            refresh_days=args.refresh_days,
            mode=mode,
            max_records=args.max_records,
            use_epss=not args.no_epss,
            do_reconcile=not args.no_reconcile,
            refresh_provisional=refresh,
            max_refresh=args.max_refresh,
            use_cveorg=not args.no_cveorg,
            max_cveorg=args.max_cveorg,
            advance_state=advance_state,
            dry_run=args.dry_run,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"[error] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(summary, indent=2, default=str, ensure_ascii=False))
    return 0 if summary.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
