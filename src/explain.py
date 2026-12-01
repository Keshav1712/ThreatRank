"""Per-prediction explanations using LightGBM's native TreeSHAP.

``Booster.predict(..., pred_contrib=True)`` returns exact SHAP values for tree
ensembles, so the per-CVE "reasons" are genuine per-prediction contributions
rather than global feature importances relabelled as explanations.
"""
from __future__ import annotations

import numpy as np

PRETTY = {
    "cvss_base": "CVSS base score",
    "cvss_missing": "CVSS data missing",
    "desc_len": "description length",
    "desc_words": "description length (words)",
    "cpe_count": "number of affected products",
    "cvss_av": "attack vector",
    "cvss_ac": "attack complexity",
    "cvss_pr": "privileges required",
    "cvss_ui": "user interaction",
    "cvss_scope": "scope",
    "cvss_c": "confidentiality impact",
    "cvss_i": "integrity impact",
    "cvss_a": "availability impact",
    "cwe": "weakness type (CWE)",
    "vendor": "vendor",
    "product": "product",
    "kw_rce": "remote code execution keyword",
    "kw_deserialization": "deserialization keyword",
    "kw_auth_bypass": "authentication bypass keyword",
    "kw_sqli": "SQL injection keyword",
    "kw_xss": "XSS keyword",
    "kw_dos": "denial-of-service keyword",
    "kw_overflow": "memory corruption keyword",
    "kw_traversal": "path traversal keyword",
    "kw_ssrf": "SSRF keyword",
    "kw_xxe": "XXE keyword",
    "kw_csrf": "CSRF keyword",
    "kw_upload": "file upload keyword",
    "kw_priv_esc": "privilege escalation keyword",
    "kw_info_disc": "information disclosure keyword",
}


def pretty(name: str) -> str:
    if name in PRETTY:
        return PRETTY[name]
    if name.startswith("tfidf__"):
        return f"description term '{name.split('__', 1)[1]}'"
    return name


def contributions(booster, X) -> np.ndarray:
    """SHAP matrix (n_rows, n_features); the last column is the bias term.

    LightGBM returns a scipy sparse matrix when the input is sparse, so
    densify before slicing.
    """
    values = booster.predict(X, pred_contrib=True)
    if hasattr(values, "toarray"):
        values = values.toarray()
    return np.asarray(values)[:, :-1]


def reasons_from_shap(shap_row: np.ndarray, feature_names: list,
                      k: int = 5) -> list[dict]:
    order = np.argsort(-np.abs(shap_row))[:k]
    reasons = []
    for i in order:
        reasons.append({
            "feature": feature_names[i],
            "label": pretty(feature_names[i]),
            "shap": float(shap_row[i]),
            "direction": "raises risk" if shap_row[i] > 0 else "lowers risk",
        })
    return reasons


def top_reasons(booster, X_row, feature_names, k: int = 5) -> list[dict]:
    return reasons_from_shap(contributions(booster, X_row)[0], feature_names, k)
