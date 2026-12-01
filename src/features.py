"""Feature engineering: publication-time-knowable signals only.

Deliberately absent from the production matrix:
  * any age / days-since-publish feature  (censoring leak)
  * any KEV-derived field                 (label leak)
  * reference count / exploit-link flags  (post-outcome leak; kept only for
                                           the ablation in train.py)

Present: CVSS vector components, CWE, parsed CPE vendor/product, description
TF-IDF, exploit-keyword flags that describe the *nature* of the bug, and an
explicit ``cvss_missing`` indicator so unenriched CVEs are scored honestly
rather than silently imputed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, Sequence

import joblib
import numpy as np
import pandas as pd
import scipy.sparse as sp
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from . import config

KEYWORD_PATTERNS = {
    "kw_rce": r"\bremote code execution\b|\bRCE\b",
    "kw_deserialization": r"deserializ|unserialize",
    "kw_auth_bypass": r"auth(?:entication)? bypass|bypass auth|improper authentication",
    "kw_sqli": r"sql injection|\bSQLi\b",
    "kw_xss": r"cross[- ]site scripting|\bXSS\b",
    "kw_dos": r"denial of service|\bDoS\b",
    "kw_overflow": r"buffer overflow|heap overflow|stack overflow|out[- ]of[- ]bounds",
    "kw_traversal": r"path traversal|directory traversal",
    "kw_ssrf": r"server[- ]side request forgery|\bSSRF\b",
    "kw_xxe": r"\bXXE\b|xml external entit",
    "kw_csrf": r"cross[- ]site request forgery|\bCSRF\b",
    "kw_upload": r"unrestricted (?:file )?upload|arbitrary file upload",
    "kw_priv_esc": r"privilege escalation|elevation of privilege",
    "kw_info_disc": r"information disclosure|sensitive information",
}

NUMERIC_BASE = ["cvss_base", "cvss_missing", "desc_len", "desc_words", "cpe_count"]
CAT_BASE = [
    "cvss_av", "cvss_ac", "cvss_pr", "cvss_ui", "cvss_scope",
    "cvss_c", "cvss_i", "cvss_a", "cwe", "vendor", "product",
]
DESC_RE = re.compile(r"[^a-z0-9 ]+")
WS_RE = re.compile(r"\s+")

REQUIRED_INPUT = [
    "description", "cvss_base", "cvss_av", "cvss_ac", "cvss_pr", "cvss_ui",
    "cvss_scope", "cvss_c", "cvss_i", "cvss_a", "cwe", "vendor", "product",
    "cpe_count",
]


def ensure_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Fill absent optional fields so API callers can send partial records."""
    d = df.copy()
    for col in REQUIRED_INPUT:
        if col not in d.columns:
            d[col] = np.nan
    return d


def add_derived(df: pd.DataFrame) -> pd.DataFrame:
    d = ensure_columns(df)
    desc = d["description"].fillna("").astype(str)
    d["desc_clean"] = (
        desc.str.lower().str.replace(DESC_RE, " ", regex=True)
        .str.replace(WS_RE, " ", regex=True).str.strip()
    )
    for name, pattern in KEYWORD_PATTERNS.items():
        d[name] = desc.str.contains(pattern, case=False, regex=True, na=False).astype(int)
    d["desc_len"] = desc.str.len()
    d["desc_words"] = desc.str.split().str.len().fillna(0).astype(int)
    d["cvss_missing"] = d["cvss_base"].isna().astype(int)
    d["cpe_count"] = pd.to_numeric(d["cpe_count"], errors="coerce").fillna(0.0)
    for col in CAT_BASE:
        d[col] = d[col].astype("string").fillna("missing").str.lower()
    return d


def audit_duplicates(df: pd.DataFrame, min_desc_len: int = 40) -> dict:
    """Measure near-duplicate groups without deleting anything.

    Identical description + vendor + product is *not* proof of a duplicate:
    batch advisories publish several distinct CVEs with the same text.  This
    audit lets us report the size of the problem and how many positives a
    naive dedupe would remove.
    """
    desc = df["description"].fillna("").astype(str)
    norm = desc.str.lower().str.replace(DESC_RE, "", regex=True).str.replace(WS_RE, "", regex=True)
    key = (
        norm
        + "|" + df["vendor"].fillna("").astype(str).str.lower()
        + "|" + df["product"].fillna("").astype(str).str.lower()
    )
    eligible = desc.str.len() >= min_desc_len
    duplicate = key.duplicated(keep="first") & eligible

    work = df[eligible].assign(_key=key[eligible])
    sizes = work.groupby("_key").size()
    multi = sizes[sizes > 1]
    if len(multi):
        group = work[work["_key"].isin(multi.index)]
        same_cpe = group.groupby("_key")["cpe_first"].nunique(dropna=False)
        span = group.groupby("_key")["published"].agg(lambda s: (s.max() - s.min()).days)
        identical_cpe = int((same_cpe == 1).sum())
        same_day = int((span <= 1).sum())
    else:
        identical_cpe = same_day = 0

    return {
        "rows": int(len(df)),
        "duplicate_rows": int(duplicate.sum()),
        "duplicate_groups": int(len(multi)),
        "rows_in_duplicate_groups": int(multi.sum()) if len(multi) else 0,
        "positives_in_duplicate_rows": int(df.loc[duplicate, "label"].sum())
        if "label" in df.columns else 0,
        "groups_with_identical_cpe": identical_cpe,
        "groups_published_same_day": same_day,
    }


def dedupe_cves(df: pd.DataFrame, min_desc_len: int = 40) -> tuple[pd.DataFrame, int]:
    """Collapse near-duplicate CVE records (same bug, multiple IDs).

    Key = normalised description + vendor + product. Only rows with a
    reasonably long description are eligible, because short generic
    descriptions ("SQL injection") legitimately repeat across many CVEs.
    Keeps the earliest published record. Returns (deduped, number_removed).
    """
    desc = df["description"].fillna("").astype(str)
    norm = desc.str.lower().str.replace(DESC_RE, "", regex=True).str.replace(WS_RE, "", regex=True)
    key = (
        norm
        + "|" + df["vendor"].fillna("").astype(str).str.lower()
        + "|" + df["product"].fillna("").astype(str).str.lower()
    )
    eligible = desc.str.len() >= min_desc_len
    duplicate = key.duplicated(keep="first") & eligible
    out = df[~duplicate].copy()
    return out, int(duplicate.sum())


@dataclass
class FeatureBuilder:
    extra_numeric: Sequence[str] = ()
    drop_cats: Sequence[str] = ()
    tfidf: TfidfVectorizer | None = None
    vocab: dict = field(default_factory=dict)
    numeric_cols: list = field(default_factory=list)
    cat_cols: list = field(default_factory=list)
    lr_pipeline: Pipeline | None = None

    # -- internal helpers -------------------------------------------------
    def _numeric_cols(self) -> list:
        return NUMERIC_BASE + list(self.extra_numeric) + list(KEYWORD_PATTERNS)

    def _cat_cols(self) -> list:
        return [c for c in CAT_BASE if c not in set(self.drop_cats)]

    def _fit_vocab(self, d: pd.DataFrame, col: str, top_n: int) -> list:
        values = d[col].astype(str)
        values = values[values != "missing"]
        counts = values.value_counts().head(top_n)
        return counts.index.tolist()

    def _encode(self, d: pd.DataFrame) -> np.ndarray:
        cols = []
        for col in self.cat_cols:
            mapping = self.vocab[col]
            codes = d[col].astype(str).map(mapping).fillna(0).astype(np.float32).to_numpy()
            cols.append(codes)
        return np.column_stack(cols) if cols else np.empty((len(d), 0), dtype=np.float32)

    # -- public API -------------------------------------------------------
    def fit(self, df: pd.DataFrame) -> "FeatureBuilder":
        d = add_derived(df)
        self.numeric_cols = self._numeric_cols()
        self.cat_cols = self._cat_cols()

        self.tfidf = TfidfVectorizer(
            ngram_range=(1, 2),
            min_df=config.TFIDF_MIN_DF,
            max_features=config.TFIDF_MAX_FEATURES,
            sublinear_tf=True,
            strip_accents="unicode",
        )
        self.tfidf.fit(d["desc_clean"])

        top_n = {"vendor": config.VENDOR_TOP_N, "product": config.PRODUCT_TOP_N,
                 "cwe": config.CWE_TOP_N}
        for col in self.cat_cols:
            values = self._fit_vocab(d, col, top_n.get(col, 200))
            self.vocab[col] = {v: i + 1 for i, v in enumerate(values)}

        # sklearn pipeline for the logistic-regression baseline
        numeric_pipe = Pipeline([
            ("impute", SimpleImputer(strategy="median")),
            ("scale", StandardScaler()),
        ])
        cat_pipe = Pipeline([
            ("onehot", OneHotEncoder(handle_unknown="ignore", min_frequency=20,
                                     max_categories=200, sparse_output=True)),
        ])
        self.lr_pipeline = ColumnTransformer([
            ("num", numeric_pipe, self.numeric_cols),
            ("cat", cat_pipe, self.cat_cols),
        ])
        self.lr_pipeline.fit(d[self.numeric_cols + self.cat_cols])
        return self

    def _n_features(self) -> int:
        return (len(self.numeric_cols) + len(self.cat_cols)
                + len(self.tfidf.get_feature_names_out()))

    def _empty_matrix(self) -> sp.csr_matrix:
        return sp.csr_matrix((0, self._n_features()), dtype=np.float32)

    def transform(self, df: pd.DataFrame) -> tuple[sp.csr_matrix, list[str], list[int]]:
        if len(df) == 0:
            names = (self.numeric_cols + self.cat_cols
                     + list(self.tfidf.get_feature_names_out()))
            cat_idx = list(range(len(self.numeric_cols),
                                 len(self.numeric_cols) + len(self.cat_cols)))
            return self._empty_matrix(), names, cat_idx
        d = add_derived(df)
        num = d[self.numeric_cols].astype(np.float32).to_numpy()
        codes = self._encode(d)
        txt = self.tfidf.transform(d["desc_clean"])
        X = sp.hstack([sp.csr_matrix(num), sp.csr_matrix(codes), txt], format="csr")
        names = self.numeric_cols + self.cat_cols + list(self.tfidf.get_feature_names_out())
        cat_idx = list(range(len(self.numeric_cols), len(self.numeric_cols) + len(self.cat_cols)))
        return X, names, cat_idx

    def transform_lr(self, df: pd.DataFrame) -> sp.csr_matrix:
        d = add_derived(df)
        struct = self.lr_pipeline.transform(d[self.numeric_cols + self.cat_cols])
        txt = self.tfidf.transform(d["desc_clean"])
        return sp.hstack([sp.csr_matrix(struct), txt], format="csr")

    def save(self, path) -> None:
        joblib.dump(self, path)

    @staticmethod
    def load(path) -> "FeatureBuilder":
        return joblib.load(path)
