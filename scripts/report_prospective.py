"""Rebuild reports/prospective.{json,md} from the reconciled ledger.

No network access and no re-scoring: reads data/scores/reconciled.jsonl.
Useful in CI, in the dashboard, and for audit.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.live import (  # noqa: E402
    PROSPECTIVE_JSON,
    PROSPECTIVE_MD,
    RECONCILED_PATH,
    evaluate_prospective,
    read_jsonl,
    utcnow,
    write_prospective_report,
)


def main() -> int:
    rows = read_jsonl(RECONCILED_PATH)
    if not rows:
        print("[report] no reconciled rows yet; run update/reconcile first")
        return 0
    report = evaluate_prospective(rows, today=utcnow().date())
    write_prospective_report(report, PROSPECTIVE_JSON, PROSPECTIVE_MD)
    print(f"[report] {report['matured']:,} matured / "
          f"{report['pending']:,} pending -> {PROSPECTIVE_MD}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
