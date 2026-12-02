"""Live CVE pipeline: ingest -> score -> ledger -> reconcile.

Design goals
------------
1. **Prospective integrity.**  The first prediction for a ``(cve_id,
   model_version)`` pair is append-only.  Re-scoring after NVD enrichment
   updates the *latest* view and is logged, but the first probability is what
   the outcome report uses.  Otherwise a "prediction" could be improved after
   the answer was known.
2. **No silent gaps.**  The incremental window overlaps by six hours, the
   publication window and the lastModified window are separate, and every run
   writes an auditable record to ``reports/pipeline_runs.jsonl``.
3. **Multiple sources.**  NVD REST API is primary.  If it is rate-limited or
   unavailable, the NVD "recent" bulk feed is used.  CVE.org is a lookup
   fallback for CVEs NVD does not have yet (see ``src/cveorg.py``).
4. **Honest evaluation.**  EPSS is captured *at prediction time* and stored on
   the prediction row, so the eventual model-vs-EPSS comparison uses the same
   information set.  KEV outcomes are reconciled later; immature rows stay
   ``pending`` rather than being counted as negatives.

The module is deliberately free of Streamlit / FastAPI imports so the
scheduler, API and dashboard can all share it.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import math
import os
import time
from datetime import date, datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from typing import Any, Iterable

import numpy as np
import pandas as pd
import requests

from . import config
from .cveorg import delta_new_ids, fetch_cveorg_records, fetch_delta
from .nvd_parse import extract, parse_files

UTC = timezone.utc
UA = {"User-Agent": "Mozilla/5.0 (compatible; exploit-prediction-research/1.0)"}

PREDICTIONS_PATH = config.SCORES_DIR / "predictions.jsonl"
LATEST_PATH = config.SCORES_DIR / "cve_scores.jsonl"
RECONCILED_PATH = config.SCORES_DIR / "reconciled.jsonl"
REVISIONS_PATH = config.SCORES_DIR / "revisions.jsonl"
STATE_PATH = config.LIVE_DIR / "state.json"
PIPELINE_LOG = config.REPORTS_DIR / "pipeline_runs.jsonl"
PROSPECTIVE_JSON = config.REPORTS_DIR / "prospective.json"
PROSPECTIVE_MD = config.REPORTS_DIR / "prospective.md"
EPSS_CACHE = config.LIVE_DIR / "epss_current.csv.gz"
KEV_CACHE = config.LIVE_DIR / "kev.json"
RECENT_CACHE = config.LIVE_DIR / "nvdcve-2.0-recent.json.gz"

INPUT_FIELDS = (
    "cve_id", "published", "description", "cvss_base", "cvss_av", "cvss_ac",
    "cvss_pr", "cvss_ui", "cvss_scope", "cvss_c", "cvss_i", "cvss_a",
    "cwe", "vendor", "product", "cpe_count",
)


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------
def utcnow() -> datetime:
    return datetime.now(UTC)


def _parse_dt(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=UTC)
    try:
        ts = pd.to_datetime(value, utc=True, errors="coerce")
    except Exception:  # noqa: BLE001
        return None
    if pd.isna(ts):
        return None
    return ts.to_pydatetime()


def _iso(value: Any) -> str | None:
    dt = _parse_dt(value)
    if dt is None:
        return None
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _date(value: Any) -> date | None:
    dt = _parse_dt(value)
    return dt.date() if dt else None


def _clean(value: Any) -> Any:
    """Recursively convert numpy / pandas / NaN values to JSON-safe ones."""
    if value is None:
        return None
    if isinstance(value, dict):
        return {str(k): _clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    if isinstance(value, (np.bool_,)):
        return bool(value)
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating,)):
        value = float(value)
    if isinstance(value, float):
        return None if math.isnan(value) or math.isinf(value) else value
    if isinstance(value, (datetime, pd.Timestamp)):
        return _iso(value)
    if isinstance(value, date):
        return value.isoformat()
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    return value


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows: list[dict] = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def _json_line(row: dict) -> str:
    return json.dumps(_clean(row), ensure_ascii=False, allow_nan=False,
                      default=str)


def write_jsonl(path: Path, rows: Iterable[dict]) -> int:
    rows = list(rows)
    _atomic_write_text(path, "".join(_json_line(r) + "\n" for r in rows))
    return len(rows)


def append_jsonl(path: Path, rows: Iterable[dict]) -> int:
    rows = list(rows)
    if not rows:
        return 0
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        for row in rows:
            fh.write(_json_line(row) + "\n")
    return len(rows)


# ---------------------------------------------------------------------------
# State / incremental windows
# ---------------------------------------------------------------------------
def load_state(path: Path = STATE_PATH) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def save_state(state: dict, path: Path = STATE_PATH) -> None:
    _atomic_write_text(path, json.dumps(_clean(state), indent=2,
                                        ensure_ascii=False, default=str))


def compute_windows(state: dict, now: datetime | None = None,
                    lookback_days: int = config.LIVE_LOOKBACK_DAYS,
                    refresh_days: int = config.LIVE_REFRESH_DAYS
                    ) -> tuple[datetime, datetime, datetime, datetime]:
    """Return (pub_start, pub_end, mod_start, mod_end).

    If the state has a previous successful publication end we resume from it
    with a six-hour overlap.  Otherwise we look back ``lookback_days``.  The
    result is clamped to NVD's 120-day per-query limit.
    """
    now = now or utcnow()
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    end = now
    max_back = timedelta(days=config.LIVE_MAX_LOOKBACK_DAYS)
    last = _parse_dt(state.get("last_pub_end"))
    if last is not None:
        start = last - timedelta(hours=6)
    else:
        start = end - timedelta(days=max(1, int(lookback_days)))
    earliest = end - max_back
    if start < earliest:
        start = earliest
    if start >= end:
        start = end - timedelta(hours=1)
    mod_start = max(start, end - timedelta(days=max(0, int(refresh_days))))
    return start, end, mod_start, end


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------
def _headers(api_key: str | None = None) -> dict:
    headers = dict(UA)
    key = api_key or os.environ.get("NVD_API_KEY")
    if key:
        headers["apiKey"] = key
    return headers


def _get_json(url: str, params: dict, headers: dict, timeout: int = 90,
              retries: int = 3, session: requests.Session | None = None
              ) -> dict:
    session = session or requests
    delay = 15
    last_exc: Exception | None = None
    for attempt in range(retries):
        try:
            resp = session.get(url, params=params, headers=headers,
                               timeout=timeout)
            if resp.status_code in (403, 429, 500, 502, 503, 504) and \
                    attempt < retries - 1:
                time.sleep(delay)
                delay *= 2
                continue
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as exc:  # noqa: PERF203
            last_exc = exc
            if attempt >= retries - 1:
                break
            time.sleep(delay)
            delay *= 2
    raise RuntimeError(f"NVD request failed after {retries} attempts: {last_exc}")


def fetch_nvd_window(start: datetime, end: datetime, date_field: str = "pub",
                     api_key: str | None = None, page_size: int = 2000,
                     max_pages: int = 50,
                     sleep_between: float | None = None,
                     session: requests.Session | None = None) -> list[dict]:
    """Fetch one NVD API date window (publication or lastModified).

    No record cap is applied here: truncating a page would silently lose CVEs
    from the window.  ``run_update`` applies the safety cap *after* the full
    window is normalised and records the truncation in the run log.
    """
    if date_field == "lastMod":
        start_key, end_key = "lastModStartDate", "lastModEndDate"
    else:
        start_key, end_key = "pubStartDate", "pubEndDate"
    headers = _headers(api_key)
    params = {
        start_key: _iso(start),
        end_key: _iso(end),
        "resultsPerPage": page_size,
        "startIndex": 0,
    }
    if sleep_between is None:
        sleep_between = 0.7 if headers.get("apiKey") else 6.5

    records: list[dict] = []
    start_index = 0
    pages = 0
    while True:
        params["startIndex"] = start_index
        payload = _get_json(config.NVD_API_URL, params, headers,
                            session=session)
        items = payload.get("vulnerabilities") or []
        for item in items:
            records.append(extract(item["cve"]))
        pages += 1
        total = int(payload.get("totalResults") or 0)
        start_index += len(items) if items else page_size
        if not items or start_index >= total or pages >= max_pages:
            break
        time.sleep(sleep_between)
    return records


def fetch_nvd_range(start: datetime, end: datetime, chunk_days: int = 100,
                    **kwargs) -> list[dict]:
    """Fetch a range longer than NVD's 120-day limit by chunking it."""
    records: list[dict] = []
    cursor = start
    while cursor < end:
        chunk_end = min(cursor + timedelta(days=chunk_days), end)
        records.extend(fetch_nvd_window(cursor, chunk_end, **kwargs))
        cursor = chunk_end
    return records


def fetch_nvd_recent_feed(start: datetime, end: datetime,
                          cache_path: Path = RECENT_CACHE,
                          max_age_hours: float = config.LIVE_RECENT_CACHE_HOURS,
                          timeout: int = 180) -> list[dict]:
    """Bulk fallback: NVD's recent feed (all CVEs modified in the last 8 days)."""
    fresh = (cache_path.exists() and
             (time.time() - cache_path.stat().st_mtime) < max_age_hours * 3600)
    if not fresh:
        resp = requests.get(config.NVD_RECENT_URL, headers=UA, timeout=timeout,
                            stream=True)
        resp.raise_for_status()
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache_path.with_name(cache_path.name + ".tmp")
        with tmp.open("wb") as fh:
            for chunk in resp.iter_content(chunk_size=1 << 20):
                if chunk:
                    fh.write(chunk)
        os.replace(tmp, cache_path)

    records: list[dict] = []
    for row in parse_files([cache_path]):
        pub = _parse_dt(row.get("published"))
        mod = _parse_dt(row.get("last_modified"))
        if (pub and start <= pub <= end) or (mod and start <= mod <= end):
            records.append(row)
    return records


def fetch_nvd_cve(cve_id: str, timeout: int = 60) -> dict | None:
    """Fetch one CVE by ID from the NVD API (used to refresh provisional rows)."""
    try:
        payload = _get_json(config.NVD_API_URL,
                            {"cveId": cve_id}, _headers(), timeout=timeout,
                            retries=2)
    except RuntimeError:
        return None
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        return None
    return extract(vulns[0]["cve"])


# ---------------------------------------------------------------------------
# EPSS
# ---------------------------------------------------------------------------
def parse_epss_text(text: str) -> tuple[pd.DataFrame, str | None]:
    """Parse the EPSS CSV, keeping the ``#model_version,score_date`` header."""
    score_date: str | None = None
    data_lines: list[str] = []
    for line in text.splitlines():
        if line.startswith("#"):
            for part in line.lstrip("#").split(","):
                if part.lower().startswith("score_date:"):
                    score_date = part.split(":", 1)[1].strip()
            continue
        if line.strip():
            data_lines.append(line)
    if not data_lines:
        return pd.DataFrame(columns=["cve", "epss", "percentile"]), score_date
    df = pd.read_csv(StringIO("\n".join(data_lines)))
    df.columns = [str(c).strip().lower() for c in df.columns]
    if "cve" not in df.columns and "cve_id" in df.columns:
        df = df.rename(columns={"cve_id": "cve"})
    if "cve" not in df.columns:
        return pd.DataFrame(columns=["cve", "epss", "percentile"]), score_date
    df["cve"] = df["cve"].astype(str).str.strip().str.upper()
    for col in ("epss", "percentile"):
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce")
        else:
            df[col] = np.nan
    df = df.drop_duplicates("cve", keep="last")
    return df[["cve", "epss", "percentile"]], score_date


def fetch_epss(cache_path: Path = EPSS_CACHE,
               max_age_hours: float = config.LIVE_EPSS_CACHE_HOURS,
               timeout: int = 90) -> tuple[pd.DataFrame, str | None]:
    fresh = (cache_path.exists() and
             (time.time() - cache_path.stat().st_mtime) < max_age_hours * 3600)
    if not fresh:
        try:
            resp = requests.get(config.EPSS_CURRENT_URL, headers=UA,
                                timeout=timeout)
            resp.raise_for_status()
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = cache_path.with_name(cache_path.name + ".tmp")
            tmp.write_bytes(resp.content)
            os.replace(tmp, cache_path)
        except requests.RequestException:
            if not cache_path.exists():
                return pd.DataFrame(columns=["cve", "epss", "percentile"]), None
    try:
        with gzip.open(cache_path, "rt", encoding="utf-8",
                       errors="replace") as fh:
            return parse_epss_text(fh.read())
    except (OSError, UnicodeDecodeError):
        return pd.DataFrame(columns=["cve", "epss", "percentile"]), None


def attach_epss(records: list[dict], epss: pd.DataFrame,
                score_date: str | None) -> list[dict]:
    lookup = {} if epss is None or epss.empty else \
        epss.set_index("cve").to_dict(orient="index")
    for record in records:
        cve = str(record.get("cve_id") or "").upper()
        row = lookup.get(cve) or {}
        record["epss"] = (float(row["epss"])
                          if row.get("epss") is not None and
                          pd.notna(row.get("epss")) else None)
        record["epss_percentile"] = (float(row["percentile"])
                                     if row.get("percentile") is not None and
                                     pd.notna(row.get("percentile")) else None)
        record["epss_date"] = score_date
    return records


# ---------------------------------------------------------------------------
# KEV
# ---------------------------------------------------------------------------
def fetch_kev(cache_path: Path = KEV_CACHE,
              max_age_hours: float = config.LIVE_KEV_CACHE_HOURS,
              timeout: int = 90) -> dict[str, dict]:
    fresh = (cache_path.exists() and
             (time.time() - cache_path.stat().st_mtime) < max_age_hours * 3600)
    if not fresh:
        try:
            resp = requests.get(config.KEV_URL, headers=UA, timeout=timeout)
            resp.raise_for_status()
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = cache_path.with_name(cache_path.name + ".tmp")
            tmp.write_text(resp.text, encoding="utf-8")
            os.replace(tmp, cache_path)
        except requests.RequestException:
            if not cache_path.exists():
                return {}
    try:
        payload = json.loads(cache_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}
    out: dict[str, dict] = {}
    for vuln in payload.get("vulnerabilities") or []:
        cve = str(vuln.get("cveID") or "").upper()
        if not cve:
            continue
        out[cve] = {
            "date_added": vuln.get("dateAdded"),
            "vendor": vuln.get("vendorProject"),
            "product": vuln.get("product"),
            "name": vuln.get("vulnerabilityName"),
            "ransomware": vuln.get("knownRansomwareCampaignUse"),
        }
    return out


# ---------------------------------------------------------------------------
# Records / hashing / model version
# ---------------------------------------------------------------------------
def normalise_records(records: Iterable[dict]) -> list[dict]:
    """Deduplicate by CVE, drop rejected records, keep the richest copy."""
    best: dict[str, dict] = {}
    for record in records:
        cve = str(record.get("cve_id") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        if str(record.get("vuln_status") or "").lower() == "rejected":
            continue
        if _parse_dt(record.get("published")) is None:
            continue
        record["cve_id"] = cve
        quality = _quality(record)
        previous = best.get(cve)
        if previous is None or quality >= _quality(previous):
            best[cve] = record
    return list(best.values())


def _quality(record: dict) -> tuple:
    score = sum(1 for key in ("cvss_base", "description", "vendor", "product",
                              "cwe") if record.get(key) not in (None, ""))
    if record.get("cpe_count"):
        score += 1
    modified = _parse_dt(record.get("last_modified"))
    return score, modified or datetime(1970, 1, 1, tzinfo=UTC)


def input_hash(record: dict) -> str:
    payload = {key: _clean(record.get(key)) for key in INPUT_FIELDS}
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False,
                      default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def model_version(meta: dict | None = None,
                  model_dir: Path = config.MODELS_DIR) -> str:
    """Stable identifier for the frozen artefacts (not a git commit)."""
    digest = hashlib.sha256()
    for name in ("lightgbm.txt", "model_meta.json", "decision_bands.json"):
        path = Path(model_dir) / name
        if path.exists():
            digest.update(path.read_bytes())
    snapshot = (meta or {}).get("snapshot", "unknown")
    return f"{snapshot}-{digest.hexdigest()[:8]}"


# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------
def build_prediction_row(score: dict, record: dict, mv: str, origin: str,
                         scored_at: datetime) -> dict:
    published = _parse_dt(record.get("published"))
    return {
        "prediction_id": hashlib.sha1(
            f"{record.get('cve_id')}|{mv}|{_iso(scored_at)}".encode()
        ).hexdigest()[:16],
        "cve_id": str(record.get("cve_id") or "").upper(),
        "model_version": mv,
        "first_scored_at": _iso(scored_at),
        "origin": origin,
        "published": _iso(published),
        "days_since_publish": score.get("days_since_publish"),
        "probability": float(score.get("probability", 0.0)),
        "band": score.get("band"),
        "in_window": bool(score.get("in_window")),
        "provisional": bool(score.get("provisional")),
        "verdict": score.get("verdict"),
        "band_label": score.get("band_label"),
        "severity": score.get("severity"),
        "data_completeness": score.get("data_completeness"),
        "confidence": score.get("confidence"),
        "input_hash": input_hash(record),
        "epss": record.get("epss"),
        "epss_percentile": record.get("epss_percentile"),
        "epss_date": record.get("epss_date"),
        "cvss_base": record.get("cvss_base"),
        "cwe": record.get("cwe"),
        "vendor": record.get("vendor"),
        "product": record.get("product"),
        "cpe_count": int(record.get("cpe_count") or 0),
        "source": record.get("source") or "nvd",
    }


def append_new_predictions(rows: Iterable[dict],
                           path: Path = PREDICTIONS_PATH) -> list[dict]:
    """Append only the first prediction per (cve_id, model_version)."""
    existing = {(r.get("cve_id"), r.get("model_version"))
                for r in read_jsonl(path)}
    fresh = []
    for row in rows:
        key = (row.get("cve_id"), row.get("model_version"))
        if key in existing:
            continue
        existing.add(key)
        fresh.append(row)
    append_jsonl(path, fresh)
    return fresh


def upsert_latest(rows: Iterable[dict], path: Path = LATEST_PATH,
                  scored_at: datetime | None = None,
                  reason: str = "score") -> int:
    """Merge rows into the dashboard/API view without losing first scores."""
    scored_at = scored_at or utcnow()
    latest = {r.get("cve_id"): r for r in read_jsonl(path)}
    for row in rows:
        cve = row.get("cve_id")
        if not cve:
            continue
        previous = latest.get(cve)
        merged = dict(previous or {})
        merged.update(row)
        if previous:
            merged["first_probability"] = previous.get(
                "first_probability", previous.get("probability"))
            merged["first_scored_at"] = previous.get(
                "first_scored_at", previous.get("scored_at"))
            merged["origin"] = previous.get("origin", row.get("origin"))
            merged["published"] = previous.get("published",
                                               row.get("published"))
            changed = abs(float(previous.get("probability", 0.0)) -
                          float(row.get("probability", 0.0))) > 1e-9
            merged["revisions"] = int(previous.get("revisions", 0)) + (
                1 if changed else 0)
            merged["reconciled"] = previous.get("reconciled")
        else:
            merged["first_probability"] = row.get("probability")
            merged["first_scored_at"] = row.get("first_scored_at",
                                                 _iso(scored_at))
            merged["revisions"] = 0
        merged["scored_at"] = _iso(scored_at)
        merged["last_scored_at"] = _iso(scored_at)
        merged["last_reason"] = reason
        latest[cve] = merged
    write_jsonl(path, latest.values())
    return len(rows)


def origin_for(record: dict, mode: str, now: datetime) -> str:
    """Classify a row so prospective and backfilled rows never mix silently."""
    if mode != "live":
        return mode
    published = _parse_dt(record.get("published"))
    if published is None:
        return "unknown"
    age = (now.date() - published.date()).days
    return "live" if age <= config.LIVE_FIRST_SEEN_DAYS else "late"


# ---------------------------------------------------------------------------
# Reconciliation
# ---------------------------------------------------------------------------
def reconcile_record(prediction: dict, kev: dict[str, dict], today: date,
                     horizon: int = config.HORIZON_DAYS,
                     buffer_days: int = config.OBSERVATION_BUFFER_DAYS) -> dict:
    published = _date(prediction.get("published"))
    base = {
        "cve_id": prediction.get("cve_id"),
        "prediction_id": prediction.get("prediction_id"),
        "published": prediction.get("published"),
        "probability": prediction.get("probability"),
        "band": prediction.get("band"),
        "origin": prediction.get("origin"),
        "first_scored_at": prediction.get("first_scored_at"),
        "epss": prediction.get("epss"),
        "horizon_days": horizon,
        "in_kev": False,
        "kev_date_added": None,
        "days_to_kev": None,
        "mature_at": None,
        "status": "unknown",
        "checked_at": _iso(utcnow()),
    }
    if published is None:
        return base

    mature_at = published + timedelta(days=horizon + buffer_days)
    base["mature_at"] = mature_at.isoformat()
    entry = kev.get(str(prediction.get("cve_id") or "").upper())
    if entry:
        added = _date(entry.get("date_added"))
        if added is not None:
            days = (added - published).days
            base["in_kev"] = True
            base["kev_date_added"] = added.isoformat()
            base["days_to_kev"] = days
            if 0 <= days <= horizon:
                base["status"] = "positive"
                return base
    base["status"] = "negative" if today >= mature_at else "pending"
    return base


def reconcile_ledger(predictions: list[dict], kev: dict[str, dict],
                     today: date | None = None,
                     path: Path = RECONCILED_PATH,
                     write: bool = True) -> tuple[list[dict], dict]:
    today = today or utcnow().date()
    rows = [reconcile_record(p, kev, today) for p in predictions]
    if write:
        write_jsonl(path, rows)
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    pending = [r for r in rows if r["status"] == "pending"]
    summary = {
        "checked_at": _iso(utcnow()),
        "horizon_days": config.HORIZON_DAYS,
        "buffer_days": config.OBSERVATION_BUFFER_DAYS,
        "counts": counts,
        "in_kev": sum(1 for r in rows if r["in_kev"]),
        "pending_earliest_mature": min(
            (r["mature_at"] for r in pending if r["mature_at"]), default=None),
        "pending_latest_mature": max(
            (r["mature_at"] for r in pending if r["mature_at"]), default=None),
        "rows": len(rows),
    }
    return rows, summary


def annotate_latest(rows: list[dict], path: Path = LATEST_PATH) -> None:
    """Attach the reconciled block to the dashboard/API latest view."""
    latest = {r.get("cve_id"): r for r in read_jsonl(path)}
    changed = False
    for row in rows:
        cve = row.get("cve_id")
        if cve in latest:
            latest[cve]["reconciled"] = {
                key: row.get(key) for key in
                ("status", "in_kev", "kev_date_added", "days_to_kev",
                 "mature_at", "checked_at")
            }
            changed = True
    if changed:
        write_jsonl(path, latest.values())


# ---------------------------------------------------------------------------
# Prospective report
# ---------------------------------------------------------------------------
def _metrics(y: np.ndarray, p: np.ndarray) -> dict:
    from sklearn.metrics import (average_precision_score, brier_score_loss,
                                 roc_auc_score)
    out: dict[str, Any] = {
        "n": int(len(y)),
        "positives": int(y.sum()),
        "prevalence": round(float(y.mean()), 6) if len(y) else None,
    }
    if len(y) == 0 or y.min() == y.max():
        out.update({"pr_auc": None, "roc_auc": None, "brier": None})
        return out
    out["pr_auc"] = float(average_precision_score(y, p))
    out["roc_auc"] = float(roc_auc_score(y, p))
    out["brier"] = float(brier_score_loss(y, p))
    order = np.argsort(-p)
    ys = y[order]
    for k in (10, 25, 50, 100):
        kk = min(k, len(ys))
        tp = int(ys[:kk].sum())
        out[f"precision@{k}"] = round(tp / kk, 4) if kk else None
        out[f"recall@{k}"] = round(tp / int(y.sum()), 4) if y.sum() else None
    return out


def _bootstrap_ci(y: np.ndarray, p: np.ndarray, rounds: int = 500,
                  seed: int = config.SEED) -> list[float] | None:
    from sklearn.metrics import average_precision_score
    if len(y) < 20 or y.sum() < 2:
        return None
    rng = np.random.default_rng(seed)
    values = []
    n = len(y)
    for _ in range(rounds):
        idx = rng.integers(0, n, n)
        yy, pp = y[idx], p[idx]
        if yy.min() == yy.max():
            continue
        values.append(average_precision_score(yy, pp))
    if len(values) < 20:
        return None
    return [float(np.percentile(values, 2.5)),
            float(np.percentile(values, 97.5))]


def evaluate_prospective(rows: list[dict], today: date | None = None,
                         bootstrap_rounds: int = 500) -> dict:
    today = today or utcnow().date()
    matured = [r for r in rows if r.get("status") in ("positive", "negative")]
    pending = [r for r in rows if r.get("status") == "pending"]
    groups: dict[str, dict] = {}
    origins = sorted({r.get("origin") or "unknown" for r in matured})
    for label in ["all"] + origins:
        subset = matured if label == "all" else \
            [r for r in matured if (r.get("origin") or "unknown") == label]
        if not subset:
            continue
        y = np.array([1 if r["status"] == "positive" else 0
                      for r in subset], dtype=int)
        p = np.array([float(r.get("probability") or 0.0) for r in subset])
        item = _metrics(y, p)
        item["pr_auc_ci95"] = _bootstrap_ci(y, p, rounds=bootstrap_rounds)
        paired = [r for r in subset if r.get("epss") is not None]
        if paired:
            yy = np.array([1 if r["status"] == "positive" else 0
                           for r in paired], dtype=int)
            pm = np.array([float(r.get("probability") or 0.0) for r in paired])
            pe = np.array([float(r.get("epss") or 0.0) for r in paired])
            item["epss_comparison"] = {
                "n": int(len(paired)),
                "model": _metrics(yy, pm),
                "epss": _metrics(yy, pe),
            }
        groups[label] = item

    return {
        "as_of": today.isoformat(),
        "horizon_days": config.HORIZON_DAYS,
        "maturity_buffer_days": config.OBSERVATION_BUFFER_DAYS,
        "total_predictions": len(rows),
        "matured": len(matured),
        "pending": len(pending),
        "status_counts": {
            status: sum(1 for r in rows if r.get("status") == status)
            for status in ("positive", "negative", "pending", "unknown")
        },
        "pending_earliest_mature": min(
            (r.get("mature_at") for r in pending if r.get("mature_at")),
            default=None),
        "pending_latest_mature": max(
            (r.get("mature_at") for r in pending if r.get("mature_at")),
            default=None),
        "groups": groups,
        "note": (
            "Only rows whose 180-day horizon plus the 30-day KEV reporting "
            "buffer has passed are counted as negatives.  Pending rows are "
            "not silently treated as negatives.  'live' rows were first "
            "scored within 7 days of publication; 'backfill'/'late' rows are "
            "reported separately."
        ),
    }


def _fmt(value: Any, digits: int = 4) -> str:
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def write_prospective_report(summary: dict, json_path: Path = PROSPECTIVE_JSON,
                             md_path: Path = PROSPECTIVE_MD) -> None:
    _atomic_write_text(json_path, json.dumps(_clean(summary), indent=2,
                                             ensure_ascii=False, default=str))
    lines = [
        "# Prospective outcome report",
        "",
        f"As of **{summary['as_of']}** · horizon **{summary['horizon_days']} days** "
        f"· KEV buffer **{summary['maturity_buffer_days']} days**",
        "",
        f"Predictions in ledger: **{summary['total_predictions']:,}** · "
        f"matured: **{summary['matured']:,}** · "
        f"pending: **{summary['pending']:,}**",
        "",
        "## Status",
        "",
        "| status | rows |",
        "|---|---:|",
    ]
    for status, count in summary.get("status_counts", {}).items():
        lines.append(f"| {status} | {count:,} |")
    if summary.get("pending_earliest_mature"):
        lines += ["", f"Next maturity: **{summary['pending_earliest_mature']}** · "
                       f"last pending maturity: **{summary['pending_latest_mature']}**"]

    groups = summary.get("groups") or {}
    if not groups:
        lines += [
            "",
            "## Not yet estimable",
            "",
            "No 180-day outcomes have matured yet. This is expected for a live "
            "feed started recently: a CVE published today becomes a mature "
            "negative only after 180 + 30 days. The report will populate "
            "automatically as rows mature.",
        ]
    else:
        lines += [
            "",
            "## Matured outcomes",
            "",
            "| group | n | positives | prevalence | PR-AUC | 95% CI | Brier | P@10 | R@10 |",
            "|---|---:|---:|---:|---:|---|---:|---:|---:|",
        ]
        for name, item in groups.items():
            ci = item.get("pr_auc_ci95")
            ci_text = f"{ci[0]:.3f}–{ci[1]:.3f}" if ci else "—"
            lines.append(
                f"| {name} | {item['n']:,} | {item['positives']:,} | "
                f"{_fmt(item.get('prevalence'))} | {_fmt(item.get('pr_auc'))} | "
                f"{ci_text} | {_fmt(item.get('brier'))} | "
                f"{_fmt(item.get('precision@10'))} | "
                f"{_fmt(item.get('recall@10'))} |"
            )
        for name, item in groups.items():
            comp = item.get("epss_comparison")
            if not comp:
                continue
            lines += [
                "",
                f"### Model vs EPSS — {name} (paired rows, n={comp['n']:,})",
                "",
                "| ranker | PR-AUC | Brier | P@10 |",
                "|---|---:|---:|---:|",
                f"| LightGBM | {_fmt(comp['model'].get('pr_auc'))} | "
                f"{_fmt(comp['model'].get('brier'))} | "
                f"{_fmt(comp['model'].get('precision@10'))} |",
                f"| EPSS at prediction | {_fmt(comp['epss'].get('pr_auc'))} | "
                f"{_fmt(comp['epss'].get('brier'))} | "
                f"{_fmt(comp['epss'].get('precision@10'))} |",
            ]
    lines += ["", "## Notes", "", summary.get("note", ""), ""]
    _atomic_write_text(md_path, "\n".join(lines))


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------
def _fetch_records(state: dict, now: datetime, lookback_days: int,
                   refresh_days: int,
                   session: requests.Session | None = None
                   ) -> tuple[list[dict], str, dict]:
    pub_start, pub_end, mod_start, mod_end = compute_windows(
        state, now, lookback_days, refresh_days)
    source = "nvd_api"
    try:
        records = fetch_nvd_range(pub_start, pub_end, session=session)
    except Exception as exc:  # noqa: BLE001
        print(f"[fallback] NVD API failed ({exc}); using recent feed")
        source = "nvd_recent_feed"
        try:
            records = fetch_nvd_recent_feed(pub_start, pub_end)
        except Exception as exc2:  # noqa: BLE001
            raise RuntimeError(
                f"both NVD API and recent feed failed: {exc}; {exc2}") from exc2
    window = {
        "pub_start": _iso(pub_start), "pub_end": _iso(pub_end),
        "mod_start": _iso(mod_start), "mod_end": _iso(mod_end),
    }
    return records, source, window


def _score_records(records: list[dict], now: datetime):
    from .predict import Scorer
    scorer = Scorer.load()
    mv = model_version(scorer.meta)
    scores = scorer.score_records(records, today=now.date(), explain=False)
    return scorer, mv, scores


def run_update(lookback_days: int = config.LIVE_LOOKBACK_DAYS,
               refresh_days: int = config.LIVE_REFRESH_DAYS,
               mode: str = "live", max_records: int = config.LIVE_MAX_RECORDS,
               use_epss: bool = True, do_reconcile: bool = True,
               refresh_provisional: bool = True, max_refresh: int = 20,
               use_cveorg: bool = True,
               max_cveorg: int = config.LIVE_CVEORG_MAX,
               advance_state: bool = True, dry_run: bool = False,
               now: datetime | None = None,
               state_path: Path = STATE_PATH,
               predictions_path: Path = PREDICTIONS_PATH,
               latest_path: Path = LATEST_PATH,
               reconciled_path: Path = RECONCILED_PATH,
               revisions_path: Path = REVISIONS_PATH,
               pipeline_log: Path = PIPELINE_LOG,
               prospective_json: Path = PROSPECTIVE_JSON,
               prospective_md: Path = PROSPECTIVE_MD,
               session: requests.Session | None = None
               ) -> dict:
    """Run one ingestion/scoring/reconciliation cycle.

    ``mode`` is ``live`` (advance the state), ``backfill`` (do not advance the
    live cursor) or ``bootstrap``.  ``dry_run`` writes nothing.
    """
    started = time.time()
    now = now or utcnow()
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    state = load_state(state_path)
    summary: dict[str, Any] = {
        "run_at": _iso(now), "mode": mode, "lookback_days": lookback_days,
        "origin": mode, "ok": False, "error": None,
    }
    try:
        records, source, window = _fetch_records(
            state, now, lookback_days, refresh_days, session)
        summary.update({"source": source, "window": window,
                        "fetched_raw": len(records)})
        records = normalise_records(records)
        if max_records and len(records) > max_records:
            records.sort(key=lambda r: _parse_dt(r.get("published")) or
                         datetime(1970, 1, 1, tzinfo=UTC), reverse=True)
            summary["truncated"] = len(records) - max_records
            records = records[:max_records]

        # CVE.org publishes CNA records before NVD enrichment.  Add only IDs
        # that are neither in this NVD batch nor already in the ledger, so NVD
        # stays the primary (richer) source and no CVE is scored twice.
        if use_cveorg:
            try:
                delta = fetch_delta()
                known = {r.get("cve_id") for r in records}
                known |= {r.get("cve_id") for r in read_jsonl(latest_path)}
                entries = [
                    entry for entry in (delta.get("new") or [])
                    if str(entry.get("cveId") or "").upper() not in known
                ]
                early = fetch_cveorg_records(entries, max_records=max_cveorg)
                # Do not pull ancient CNA records into a live feed.  The model
                # refuses a verdict outside its 180-day window anyway.
                cutoff = now - timedelta(days=config.PREDICTION_WINDOW_DAYS)
                early = [
                    r for r in early
                    if (_parse_dt(r.get("published")) or now) >= cutoff
                ]
                if early:
                    records = normalise_records(records + early)
                summary["cveorg"] = {
                    "delta_new": len(delta_new_ids(delta)),
                    "candidates": len(entries),
                    "added": len(early),
                }
            except Exception as exc:  # noqa: BLE001
                summary["cveorg"] = {
                    "error": f"{type(exc).__name__}: {exc}"}

        summary["fetched"] = len(records)

        if use_epss:
            epss, epss_date = fetch_epss()
            records = attach_epss(records, epss, epss_date)
            summary["epss_date"] = epss_date
        else:
            summary["epss_date"] = None

        if not records:
            summary.update({"new_predictions": 0, "refreshed": 0})
        else:
            scorer, mv, scores = _score_records(records, now)
            summary["model_version"] = mv
            scored_at = utcnow()
            pred_rows = []
            latest_rows = []
            for record, score in zip(records, scores):
                row = build_prediction_row(
                    score, record, mv, origin_for(record, mode, now), scored_at)
                pred_rows.append(row)
                latest_rows.append(dict(row))
            if not dry_run:
                fresh = append_new_predictions(pred_rows, predictions_path)
                upsert_latest(latest_rows, latest_path, scored_at=scored_at)
                summary["new_predictions"] = len(fresh)
                summary["updated_latest"] = len(latest_rows)
                summary["provisional"] = sum(
                    1 for r in pred_rows if r["provisional"])
            else:
                summary["new_predictions"] = 0
                summary["updated_latest"] = 0
                summary["provisional"] = sum(
                    1 for r in pred_rows if r["provisional"])

            if refresh_provisional and not dry_run and max_refresh > 0:
                summary["refreshed"] = _refresh_provisional(
                    scorer, mv, latest_path, revisions_path, max_refresh,
                    now, use_epss)
            else:
                summary["refreshed"] = 0

        predictions = read_jsonl(predictions_path)
        summary["ledger_total"] = len(predictions)
        if do_reconcile and predictions:
            kev = fetch_kev()
            rows, recon = reconcile_ledger(predictions, kev, now.date(),
                                           path=reconciled_path,
                                           write=not dry_run)
            if not dry_run:
                annotate_latest(rows, latest_path)
            summary["reconciled"] = recon
            if not dry_run:
                report = evaluate_prospective(rows, today=now.date())
                write_prospective_report(report, prospective_json,
                                         prospective_md)
                summary["prospective"] = {
                    "matured": report["matured"],
                    "pending": report["pending"],
                }
        if advance_state and not dry_run:
            state.update({
                "last_pub_end": window["pub_end"],
                "last_mod_end": window["mod_end"],
                "last_run_at": _iso(now),
                "last_source": source,
                "last_model_version": (summary.get("model_version") or
                                       state.get("last_model_version")),
                "last_new_predictions": summary.get("new_predictions", 0),
                "last_status": "ok",
            })
            state.pop("last_error", None)
            save_state(state, state_path)
        summary["duration_s"] = round(time.time() - started, 1)
        summary["ok"] = True
    except Exception as exc:  # noqa: BLE001
        summary["error"] = f"{type(exc).__name__}: {exc}"
        summary["duration_s"] = round(time.time() - started, 1)
        if not dry_run:
            state["last_status"] = "error"
            state["last_error"] = summary["error"]
            state["last_run_at"] = _iso(now)
            save_state(state, state_path)
        raise
    finally:
        if not dry_run:
            append_jsonl(pipeline_log, [summary])
    return summary


def _refresh_provisional(scorer, mv: str, latest_path: Path,
                         revisions_path: Path, max_refresh: int,
                         now: datetime, use_epss: bool) -> int:
    """Re-check a few provisional CVEs for late NVD enrichment.

    The first prediction is never overwritten; the revision is appended to
    ``revisions.jsonl`` and only the dashboard view is refreshed.
    """
    latest = {r.get("cve_id"): r for r in read_jsonl(latest_path)}
    candidates = [
        r for r in latest.values()
        if r.get("provisional") and r.get("cve_id") and
        (r.get("days_since_publish") is None or
         int(r.get("days_since_publish") or 0) <= 21)
    ]
    # Oldest provisional rows first: they are the most likely to have been
    # enriched by NVD since the first score.
    candidates.sort(key=lambda r: r.get("published") or "")
    candidates = candidates[:max_refresh]
    if not candidates:
        return 0

    epss = None
    epss_date = None
    if use_epss:
        epss, epss_date = fetch_epss()

    refreshed = 0
    delay = 0.7 if os.environ.get("NVD_API_KEY") else 6.5
    for index, row in enumerate(candidates):
        if index:
            time.sleep(delay)
        record = fetch_nvd_cve(row["cve_id"])
        if record is None:
            continue
        if epss is not None:
            record = attach_epss([record], epss, epss_date)[0]
        old_hash = row.get("input_hash")
        if input_hash(record) == old_hash and not record.get("cvss_base"):
            continue
        score = scorer.score_records([record], today=now.date(),
                                     explain=False)[0]
        new_row = build_prediction_row(score, record, mv,
                                       row.get("origin") or "live", now)
        new_row["first_probability"] = row.get("first_probability",
                                               row.get("probability"))
        new_row["first_scored_at"] = row.get(
            "first_scored_at", row.get("scored_at"))
        upsert_latest([new_row], latest_path, scored_at=now,
                      reason="nvd_enrichment")
        append_jsonl(revisions_path, [{
            "cve_id": row["cve_id"],
            "at": _iso(now),
            "reason": "nvd_enrichment",
            "old_probability": row.get("probability"),
            "new_probability": new_row.get("probability"),
            "old_input_hash": old_hash,
            "new_input_hash": new_row.get("input_hash"),
        }])
        refreshed += 1
    return refreshed
