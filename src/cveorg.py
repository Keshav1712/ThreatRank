"""CVE.org (CVE Services) lookup and CVE JSON 5.0 parsing.

NVD is the source of the CVSS/CPE fields the model uses, but NVD lags CVE.org
for newly assigned IDs and sometimes rejects/omits records.  This module is a
second acquisition path: the dashboard and API fall back to CVE.org when NVD
returns nothing.  Records from here are marked ``source="cve.org"`` and are
usually ``provisional`` (no CPE count / possibly no CVSS).

API: https://cveawg.mitre.org/api/cve/CVE-YYYY-NNNNN
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

import requests

from . import config

UA = {"User-Agent": "Mozilla/5.0 (compatible; exploit-prediction-research/1.0)"}
CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
DELTA_CACHE = config.LIVE_DIR / "cveorg_delta.json"


def _first_en(items: list[dict] | None) -> str | None:
    if not items:
        return None
    for item in items:
        if str(item.get("lang", "")).lower().startswith("en"):
            return item.get("value")
    return items[0].get("value")


def _cwe(cna: dict) -> str | None:
    for problem in cna.get("problemTypes") or []:
        for desc in problem.get("descriptions") or []:
            match = CWE_RE.search(str(desc.get("description") or ""))
            if match:
                return f"CWE-{match.group(1)}"
    return None


def _metric_container(payload: dict) -> dict | None:
    containers = payload.get("containers") or {}
    for cna in [containers.get("cna")] + list(containers.get("adp") or []):
        if not cna:
            continue
        for metric in cna.get("metrics") or []:
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                if key in metric and isinstance(metric[key], dict):
                    return metric[key]
    return None


_V3_MAP = {
    "AV": {"N": "network", "A": "adjacent", "L": "local", "P": "physical"},
    "AC": {"L": "low", "H": "high"},
    "PR": {"N": "none", "L": "low", "H": "high"},
    "UI": {"N": "none", "R": "required"},
    "S": {"U": "unchanged", "C": "changed"},
    "C": {"H": "high", "L": "low", "N": "none"},
    "I": {"H": "high", "L": "low", "N": "none"},
    "A": {"H": "high", "L": "low", "N": "none"},
}
_V4_MAP = {
    "AV": {"N": "network", "A": "adjacent", "L": "local", "P": "physical"},
    "AC": {"L": "low", "H": "high"},
    "PR": {"N": "none", "L": "low", "H": "high"},
    "UI": {"N": "none", "P": "passive", "A": "active"},
    "VC": {"H": "high", "L": "low", "N": "none"},
    "VI": {"H": "high", "L": "low", "N": "none"},
    "VA": {"H": "high", "L": "low", "N": "none"},
}


def _vector_fields(vector: str | None) -> dict:
    if not vector:
        return {}
    parts = {}
    for token in str(vector).split("/"):
        if ":" in token:
            key, value = token.split(":", 1)
            parts[key.upper()] = value.upper()
    is_v4 = str(vector).startswith("CVSS:4")
    mapping = _V4_MAP if is_v4 else _V3_MAP
    out = {}
    for key, target in (("AV", "cvss_av"), ("AC", "cvss_ac"),
                        ("PR", "cvss_pr"), ("UI", "cvss_ui")):
        if key in parts and key in mapping:
            out[target] = mapping[key].get(parts[key])
    for key, target in (("C", "cvss_c"), ("I", "cvss_i"), ("A", "cvss_a"),
                        ("VC", "cvss_c"), ("VI", "cvss_i"), ("VA", "cvss_a")):
        if key in parts and key in mapping and target not in out:
            out[target] = mapping[key].get(parts[key])
    if is_v4:
        # CVSS v4 has no Scope; any subsequent-system impact implies a change.
        out["cvss_scope"] = "changed" if any(
            parts.get(k, "N") != "N" for k in ("SC", "SI", "SA")) else "unchanged"
    elif "S" in parts:
        out["cvss_scope"] = _V3_MAP["S"].get(parts["S"])
    return out


def parse_cveorg(payload: dict) -> dict | None:
    """Map a CVE JSON 5.0 record onto the project's flat schema."""
    metadata = payload.get("cveMetadata") or {}
    cve_id = metadata.get("cveId")
    if not cve_id:
        return None
    containers = payload.get("containers") or {}
    cna = containers.get("cna") or {}

    description = _first_en(cna.get("descriptions"))
    if not description:
        for adp in containers.get("adp") or []:
            description = _first_en(adp.get("descriptions"))
            if description:
                break

    affected = cna.get("affected") or []
    vendor = product = None
    if affected:
        vendor = affected[0].get("vendor")
        product = affected[0].get("product")

    metric = _metric_container(payload) or {}
    vector = metric.get("vectorString")
    cvss_base = metric.get("baseScore")
    refs = cna.get("references") or []
    has_exploit = int(any(
        "exploit" in [str(t).lower() for t in (ref.get("tags") or [])]
        for ref in refs))

    row = {
        "cve_id": cve_id,
        "published": metadata.get("datePublished"),
        "last_modified": metadata.get("dateUpdated"),
        "vuln_status": metadata.get("state"),
        "description": description,
        "cwe": _cwe(cna),
        "cpe_first": None,
        "vendor": vendor,
        "product": product,
        "cpe_count": 0,
        "reference_count": len(refs),
        "has_exploit_ref": has_exploit,
        "cvss_base": cvss_base,
        "source": "cve.org",
    }
    row.update(_vector_fields(vector))
    return row


def fetch_cveorg(cve_id: str, timeout: int = 30) -> dict | None:
    url = config.CVEORG_API_URL.format(cve_id=cve_id.upper())
    try:
        resp = requests.get(url, headers=UA, timeout=timeout)
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return parse_cveorg(resp.json())
    except (requests.RequestException, ValueError):
        return None


# ---------------------------------------------------------------------------
# CVE.org delta feed (early discovery)
# ---------------------------------------------------------------------------
def fetch_delta(cache_path: Path = DELTA_CACHE,
                max_age_minutes: float = config.LIVE_CVEORG_CACHE_MINUTES,
                timeout: int = 60) -> dict:
    """Fetch the CVE.org cvelistV5 delta manifest.

    The manifest lists CVE IDs added/updated by CVE.org since the previous
    snapshot.  It is public GitHub-hosted JSON, so no CVE Services credentials
    are required.
    """
    fresh = (cache_path.exists() and
             (time.time() - cache_path.stat().st_mtime) <
             max_age_minutes * 60)
    if not fresh:
        resp = requests.get(config.CVEORG_DELTA_URL, headers=UA,
                            timeout=timeout)
        resp.raise_for_status()
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache_path.with_name(cache_path.name + ".tmp")
        tmp.write_text(resp.text, encoding="utf-8")
        os.replace(tmp, cache_path)
    return json.loads(cache_path.read_text(encoding="utf-8"))


def delta_new_ids(delta: dict) -> list[str]:
    """Only the ``new`` entries: updates are not new publications."""
    out: list[str] = []
    seen: set[str] = set()
    for item in delta.get("new") or []:
        cve = str(item.get("cveId") or "").strip().upper()
        if cve.startswith("CVE-") and cve not in seen:
            seen.add(cve)
            out.append(cve)
    return out


def fetch_cveorg_records(entries: list[dict],
                         max_records: int = config.LIVE_CVEORG_MAX,
                         sleep: float = 0.2,
                         timeout: int = 30) -> list[dict]:
    """Fetch full CVE JSON 5.0 records for delta entries.

    Uses the ``githubLink`` in the delta manifest (raw GitHub) instead of the
    CVE Services API, which avoids the API's organisation-header requirement.
    """
    records: list[dict] = []
    for index, entry in enumerate(entries[:max_records]):
        if index:
            time.sleep(sleep)
        link = entry.get("githubLink")
        cve_id = str(entry.get("cveId") or "").upper()
        try:
            if link:
                resp = requests.get(link, headers=UA, timeout=timeout)
                if resp.status_code == 404:
                    continue
                resp.raise_for_status()
                payload = resp.json()
            elif cve_id:
                record = fetch_cveorg(cve_id, timeout=timeout)
                if record is not None:
                    record["source"] = "cve.org_delta"
                    records.append(record)
                continue
            else:
                continue
        except (requests.RequestException, ValueError):
            continue
        record = parse_cveorg(payload)
        if record is None:
            continue
        if str(record.get("vuln_status") or "").upper() in (
                "REJECTED", "WITHDRAWN", "RESERVED"):
            continue
        record["source"] = "cve.org_delta"
        records.append(record)
    return records
