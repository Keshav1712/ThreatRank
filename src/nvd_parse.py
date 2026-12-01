"""Stream-parse NVD CVE JSON 2.0 feeds into flat records.

Uses ijson so a ~250 MB decompressed feed never has to be held in memory as
Python objects all at once (important on a 6 GB machine).
"""
from __future__ import annotations

import gzip
import re
from pathlib import Path
from typing import Iterable, Iterator

import ijson

try:  # faster C backend when the wheel ships it
    from ijson.backends import yajl2_c as _backend

    _items = _backend.items
except Exception:  # noqa: BLE001
    _items = ijson.items

CWE_RE = re.compile(r"CWE-(\d+)")
CPE_RE = re.compile(r"^cpe:2\.3:(?P<part>[^:]*):(?P<vendor>[^:]*):(?P<product>[^:]*):")


def iter_cves(gz_path: Path) -> Iterator[dict]:
    with gzip.open(gz_path, "rb") as fh:
        yield from _items(fh, "vulnerabilities.item.cve", use_float=True)


def _first_en(descriptions) -> str | None:
    if not descriptions:
        return None
    for d in descriptions:
        if d.get("lang") == "en":
            return d.get("value")
    return descriptions[0].get("value")


def _metric(cve: dict):
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            return key, arr[0]
    return None, None


def _cvss_fields(key: str | None, metric: dict | None) -> dict:
    if not metric:
        return {}
    data = metric.get("cvssData") or {}
    out = {"cvss_base": data.get("baseScore")}
    if key == "cvssMetricV2":
        out.update(
            cvss_av=data.get("accessVector"),
            cvss_ac=data.get("accessComplexity"),
            cvss_pr=data.get("authentication"),
            cvss_ui=None,
            cvss_scope=None,
            cvss_c=data.get("confidentialityImpact"),
            cvss_i=data.get("integrityImpact"),
            cvss_a=data.get("availabilityImpact"),
        )
    else:
        out.update(
            cvss_av=data.get("attackVector"),
            cvss_ac=data.get("attackComplexity"),
            cvss_pr=data.get("privilegesRequired"),
            cvss_ui=data.get("userInteraction"),
            cvss_scope=data.get("scope"),
            cvss_c=data.get("confidentialityImpact"),
            cvss_i=data.get("integrityImpact"),
            cvss_a=data.get("availabilityImpact"),
        )
    return out


def _cwe(cve: dict) -> str | None:
    for weakness in cve.get("weaknesses") or []:
        for desc in weakness.get("description") or []:
            match = CWE_RE.search(desc.get("value") or "")
            if match:
                return f"CWE-{match.group(1)}"
    return None


def _cpe_info(cve: dict) -> tuple[str | None, str | None, str | None, int]:
    criteria: list[str] = []
    for cfg in cve.get("configurations") or []:
        for node in cfg.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                crit = match.get("criteria")
                if crit:
                    criteria.append(crit)
    vendor = product = None
    if criteria:
        m = CPE_RE.match(criteria[0])
        if m:
            vendor = None if m.group("vendor") in ("*", "-", "") else m.group("vendor")
            product = None if m.group("product") in ("*", "-", "") else m.group("product")
    return criteria[0] if criteria else None, vendor, product, len(criteria)


def _ref_info(cve: dict) -> tuple[int, int]:
    refs = cve.get("references") or []
    has_exploit = 0
    for ref in refs:
        if "Exploit" in (ref.get("tags") or []):
            has_exploit = 1
            break
    return len(refs), has_exploit


def extract(cve: dict) -> dict:
    key, metric = _metric(cve)
    cpe_first, vendor, product, cpe_count = _cpe_info(cve)
    ref_count, has_exploit_ref = _ref_info(cve)
    row = {
        "cve_id": cve.get("id"),
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "vuln_status": cve.get("vulnStatus"),
        "description": _first_en(cve.get("descriptions")),
        "cwe": _cwe(cve),
        "cpe_first": cpe_first,
        "vendor": vendor,
        "product": product,
        "cpe_count": cpe_count,
        # reference signals are kept ONLY for the leakage ablation; they are
        # never part of the production feature matrix.
        "reference_count": ref_count,
        "has_exploit_ref": has_exploit_ref,
    }
    row.update(_cvss_fields(key, metric))
    return row


def parse_files(paths: Iterable[Path]) -> Iterator[dict]:
    for path in paths:
        print(f"[nvd] parsing {Path(path).name}")
        for cve in iter_cves(Path(path)):
            row = extract(cve)
            if row.get("cve_id"):
                yield row
