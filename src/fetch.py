"""Download and cache the three public feeds used by the project.

Every run is pinned to a snapshot date and writes unmodified copies under
``data/raw/<snapshot>/`` so that evaluation numbers stay re-derivable even
though all three feeds change daily.
"""
from __future__ import annotations

import time
from datetime import date
from pathlib import Path

import requests

from . import config

UA = {"User-Agent": "Mozilla/5.0 (compatible; exploit-prediction-research/1.0)"}


def snapshot_dir(snapshot: date) -> Path:
    d = config.RAW_DIR / snapshot.isoformat()
    d.mkdir(parents=True, exist_ok=True)
    return d


def download(url: str, dest: Path, timeout: int = 180, retries: int = 4,
             headers: dict | None = None) -> Path:
    """Idempotent streaming download. Skips if dest already exists."""
    dest = Path(dest)
    if dest.exists() and dest.stat().st_size > 0:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    last: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            with requests.get(url, stream=True, timeout=timeout,
                              headers=headers or UA) as resp:
                resp.raise_for_status()
                tmp = dest.with_name(dest.name + ".part")
                with open(tmp, "wb") as fh:
                    for chunk in resp.iter_content(chunk_size=1 << 20):
                        if chunk:
                            fh.write(chunk)
                tmp.replace(dest)
            return dest
        except Exception as exc:  # noqa: BLE001 - retried below
            last = exc
            if attempt < retries:
                time.sleep(2 * attempt)
    raise RuntimeError(f"download failed: {url}") from last


def fetch_kev(snapshot: date) -> Path:
    return download(config.KEV_URL, snapshot_dir(snapshot) / "kev.json")


def fetch_nvd_year(year: int, snapshot: date) -> Path:
    url = config.NVD_YEAR_URL.format(year=year)
    dest = snapshot_dir(snapshot) / "nvd" / f"nvdcve-2.0-{year}.json.gz"
    return download(url, dest)


def fetch_all_nvd(snapshot: date) -> list[Path]:
    out: list[Path] = []
    for year in config.NVD_YEARS:
        try:
            out.append(fetch_nvd_year(year, snapshot))
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] NVD {year} failed: {exc}")
    return out


def fetch_epss(snapshot: date) -> Path:
    """Fetch the EPSS snapshot for ``snapshot``.

    Tries the dated archive first (needed for a fair baseline), then falls
    back to the current file if that date is not archived.
    """
    dest = snapshot_dir(snapshot) / "epss.csv.gz"
    if dest.exists() and dest.stat().st_size > 0:
        return dest
    try:
        return download(config.EPSS_ARCHIVE_URL.format(date=snapshot.isoformat()), dest)
    except Exception:  # noqa: BLE001
        return download(config.EPSS_CURRENT_URL, dest)


def fetch_epss_for(date_str: str) -> Path:
    """Download a specific historical EPSS archive into raw/epss/."""
    dest = config.RAW_DIR / "epss" / f"epss_{date_str}.csv.gz"
    return download(config.EPSS_ARCHIVE_URL.format(date=date_str), dest)
