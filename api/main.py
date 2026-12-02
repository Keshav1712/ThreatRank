"""FastAPI backend for the exploit-prediction dashboard.

Run:  uvicorn api.main:app --reload --port 8000

Read-only except ``/score``.  The live feed is produced by
``scripts/update_cves.py`` (scheduled) and never mutated by the API.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import date
from pathlib import Path

import pandas as pd
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src import config  # noqa: E402
from src.live import (  # noqa: E402
    LATEST_PATH,
    PIPELINE_LOG,
    PROSPECTIVE_JSON,
    STATE_PATH,
    model_version,
    read_jsonl,
)
from src.lookup import get_cve  # noqa: E402
from src.predict import BAND_LABELS, Scorer, verdict_for  # noqa: E402

app = FastAPI(title="Exploit Prediction API", version="1.1")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in
                   os.environ.get("CORS_ORIGINS", "*").split(",") if o.strip()],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)
_scorer: Scorer | None = None


def scorer() -> Scorer:
    global _scorer
    if _scorer is None:
        try:
            _scorer = Scorer.load()
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=503,
                                detail=f"model not available: {exc}") from exc
    return _scorer


class ScoreRequest(BaseModel):
    records: list[dict] | None = None
    record: dict | None = None


def _latest_rows() -> list[dict]:
    """Ledger rows plus display fields derived from the stored band/CVSS.

    Stored ``verdict`` strings are historical (first-prediction text), so the
    API recomputes the label instead of trusting them.
    """
    rows = read_jsonl(LATEST_PATH)
    for row in rows:
        band = row.get("band")
        provisional = bool(row.get("provisional"))
        row.update(Scorer.assess(
            row, band, bool(row.get("in_window")), provisional))
        row["band_label"] = BAND_LABELS.get(band, band)
        row["verdict"] = verdict_for(band, provisional)
    return rows


@app.get("/health")
def health():
    try:
        loaded = scorer()
    except HTTPException:
        return {"status": "model_not_loaded"}
    rows = _latest_rows()
    return {
        "status": "ok",
        "snapshot": loaded.meta.get("snapshot"),
        "model_version": model_version(loaded.meta),
        "test_pr_auc": loaded.meta.get("metrics", {}).get("pr_auc"),
        "live_feed_count": len(rows),
        "last_update": max((r.get("scored_at", "") for r in rows), default=None),
    }


@app.get("/bands")
def bands():
    return scorer().bands


@app.post("/score")
def score(request: ScoreRequest):
    records = request.records or ([request.record] if request.record else [])
    if not records:
        raise HTTPException(status_code=400, detail="no records supplied")
    return {"results": scorer().score_records(records, explain=len(records) <= 50)}


@app.get("/cve/{cve_id}")
def score_cve(cve_id: str):
    record = get_cve(cve_id)
    if record is None:
        raise HTTPException(status_code=404, detail="CVE not found")
    return scorer().score_record(record)


@app.get("/latest")
def latest(
    limit: int = Query(50, ge=1, le=500),
    band: str | None = Query(None, description="comma-separated: red,amber,..."),
    since: str | None = Query(None, description="ISO timestamp lower bound"),
    q: str | None = Query(None, description="substring in CVE/vendor/product"),
    sort: str = Query("recent", pattern="^(recent|risk)$"),
):
    rows = _latest_rows()
    if band:
        wanted = {b.strip().lower() for b in band.split(",") if b.strip()}
        rows = [r for r in rows if str(r.get("band", "")).lower() in wanted]
    if since:
        rows = [r for r in rows
                if str(r.get("scored_at") or r.get("first_scored_at") or "") >= since]
    if q:
        needle = q.strip().lower()
        rows = [r for r in rows if needle in " ".join(
            str(r.get(k) or "") for k in ("cve_id", "vendor", "product")).lower()]
    if sort == "risk":
        rows.sort(key=lambda r: float(r.get("probability") or 0.0), reverse=True)
    else:
        rows.sort(key=lambda r: (str(r.get("scored_at") or ""),
                                 float(r.get("probability") or 0.0)),
                  reverse=True)
    rows = rows[:limit]
    last = max((r.get("scored_at", "") for r in rows), default=None)
    return {
        "count": len(rows),
        "last_updated": last,
        "model_version": (rows[0].get("model_version") if rows else None),
        "results": rows,
    }


@app.get("/prospective")
def prospective():
    if not PROSPECTIVE_JSON.exists():
        return {"available": False,
                "detail": "no report yet; run scripts/update_cves.py"}
    try:
        report = json.loads(PROSPECTIVE_JSON.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=500, detail="report is corrupt") from exc
    return {"available": True, **report}


@app.get("/pipeline/status")
def pipeline_status():
    state = {}
    if STATE_PATH.exists():
        try:
            state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            state = {}
    runs = read_jsonl(PIPELINE_LOG)
    last = runs[-1] if runs else None
    return {"state": state, "last_run": last, "runs_recorded": len(runs)}


@app.get("/sources")
def sources():
    """What the live pipeline can ingest, and what each source is for."""
    return {
        "nvd_api": {
            "url": config.NVD_API_URL,
            "role": "primary; incremental publication + lastModified windows",
            "auth": "optional NVD_API_KEY",
        },
        "nvd_recent_feed": {
            "url": config.NVD_RECENT_URL,
            "role": "bulk fallback when the API is unavailable/rate-limited",
        },
        "cve_org_delta": {
            "url": config.CVEORG_DELTA_URL,
            "role": "early discovery of CNA-published CVEs before NVD enrichment",
        },
        "cve_org": {
            "url": config.CVEORG_API_URL,
            "role": "lookup fallback for CVEs NVD has not published/enriched",
        },
        "cisa_kev": {
            "url": config.KEV_URL,
            "role": "outcome labels and reconciliation",
        },
        "epss": {
            "url": config.EPSS_CURRENT_URL,
            "role": "captured at prediction time for a fair baseline",
        },
    }


@app.get("/ranked")
def ranked(limit: int = 50):
    """Rank the local dataset by model score (offline demo mode)."""
    df = pd.read_parquet(config.PROCESSED_DIR / "cve_dataset.parquet")
    df = df[df["eligible"]].tail(5000)
    records = df.to_dict(orient="records")
    scored = scorer().score_records(records, today=config.snapshot_date())
    in_window = [s for s in scored if s["in_window"]]
    in_window.sort(key=lambda r: r["probability"], reverse=True)
    return {"count": len(in_window[:limit]), "results": in_window[:limit]}
