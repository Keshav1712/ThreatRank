"""Look up CVE records from the local dataset or the live NVD API."""
from __future__ import annotations

import os
from functools import lru_cache

import pandas as pd
import requests

from . import config
from .cveorg import fetch_cveorg
from .nvd_parse import extract

UA = {"User-Agent": "Mozilla/5.0 (compatible; exploit-prediction-research/1.0)"}


@lru_cache(maxsize=1)
def load_dataset() -> pd.DataFrame:
    path = config.PROCESSED_DIR / "cve_dataset.parquet"
    if not path.exists():
        return pd.DataFrame()
    return pd.read_parquet(path)


def find_local(cve_id: str) -> dict | None:
    df = load_dataset()
    if df.empty:
        return None
    hit = df[df["cve_id"].str.upper() == cve_id.upper()]
    if hit.empty:
        return None
    record = hit.iloc[0].to_dict()
    record["source"] = "local_dataset"
    return record


def fetch_from_nvd(cve_id: str, timeout: int = 60) -> dict | None:
    headers = dict(UA)
    api_key = os.environ.get("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key
    try:
        resp = requests.get(config.NVD_API_URL, params={"cveId": cve_id},
                            headers=headers, timeout=timeout)
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        payload = resp.json()
    except (requests.RequestException, ValueError):
        return None
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        return None
    record = extract(vulns[0]["cve"])
    record["source"] = "nvd_api"
    return record


def get_cve(cve_id: str, allow_network: bool = True) -> dict | None:
    """Local dataset -> NVD API -> CVE.org, first hit wins."""
    cve_id = cve_id.strip().upper()
    record = find_local(cve_id)
    if record is not None:
        return record
    if not allow_network:
        return None
    record = fetch_from_nvd(cve_id)
    if record is not None:
        return record
    return fetch_cveorg(cve_id)
