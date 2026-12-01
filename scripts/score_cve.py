"""Score one CVE from the local dataset or live NVD API.

Usage: python scripts/score_cve.py CVE-2024-1234
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.lookup import get_cve  # noqa: E402
from src.predict import Scorer  # noqa: E402


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("usage: python scripts/score_cve.py CVE-YYYY-NNNN")
    cve_id = sys.argv[1].strip().upper()
    record = get_cve(cve_id)
    if record is None:
        raise SystemExit(f"{cve_id}: not found in local dataset or NVD")
    result = Scorer.load().score_record(record)
    print(json.dumps(result, indent=2, default=str))


if __name__ == "__main__":
    main()
