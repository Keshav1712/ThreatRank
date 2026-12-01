import numpy as np
import pandas as pd

from src.features import FeatureBuilder, add_derived, dedupe_cves


def frame(n=60, seed=0):
    rng = np.random.default_rng(seed)
    return pd.DataFrame({
        "cve_id": [f"CVE-2023-{i:04d}" for i in range(n)],
        "published": pd.to_datetime("2023-01-01"),
        "description": [f"remote code execution vulnerability number {i} in product"
                        for i in range(n)],
        "cwe": rng.choice(["CWE-79", "CWE-89"], n),
        "vendor": rng.choice(["microsoft", "apache"], n),
        "product": rng.choice(["windows", "httpd"], n),
        "cpe_count": rng.integers(0, 3, n),
        "cvss_base": rng.choice([7.5, 9.8, np.nan], n),
        "cvss_av": "NETWORK", "cvss_ac": "LOW", "cvss_pr": "NONE",
        "cvss_ui": "NONE", "cvss_scope": "UNCHANGED",
        "cvss_c": "HIGH", "cvss_i": "HIGH", "cvss_a": "HIGH",
        "reference_count": rng.integers(0, 9, n),
        "has_exploit_ref": rng.integers(0, 2, n),
    })


def test_no_leaky_columns_in_matrix():
    df = frame()
    builder = FeatureBuilder().fit(df)
    X, names, _ = builder.transform(df)
    joined = " ".join(names).lower()
    assert "reference" not in joined
    assert "exploit_ref" not in joined
    assert "age" not in joined
    assert "days_since" not in joined
    assert X.shape[0] == len(df)


def test_cvss_missing_indicator():
    df = frame()
    derived = add_derived(df)
    assert derived.loc[df["cvss_base"].isna(), "cvss_missing"].eq(1).all()
    assert derived.loc[df["cvss_base"].notna(), "cvss_missing"].eq(0).all()


def test_extra_numeric_ablation_column_present():
    df = frame()
    builder = FeatureBuilder(extra_numeric=("reference_count", "has_exploit_ref")).fit(df)
    _, names, _ = builder.transform(df)
    assert "reference_count" in names
    assert "has_exploit_ref" in names


def test_drop_vendor_removes_categoricals():
    df = frame()
    builder = FeatureBuilder(drop_cats=("vendor", "product")).fit(df)
    assert "vendor" not in builder.cat_cols
    assert "product" not in builder.cat_cols
    _, names, _ = builder.transform(df)
    # categorical block is exactly the remaining cat_cols
    assert builder.cat_cols == [c for c in builder.cat_cols if c in names]


def test_empty_transform_has_correct_width():
    df = frame()
    builder = FeatureBuilder().fit(df)
    X, names, cat_idx = builder.transform(df.iloc[:0])
    assert X.shape == (0, len(names))
    assert cat_idx == list(range(len(builder.numeric_cols),
                                   len(builder.numeric_cols) + len(builder.cat_cols)))


def test_dedupe_keeps_short_descriptions():
    df = frame(4)
    df["description"] = "sql injection"
    df["vendor"] = "v"
    df["product"] = "p"
    out, removed = dedupe_cves(df)
    assert removed == 0
    assert len(out) == 4


def test_dedupe_collapses_identical_long_records():
    df = frame(4)
    df["description"] = "the same long description repeated for every row here"
    df["vendor"] = "v"
    df["product"] = "p"
    out, removed = dedupe_cves(df)
    assert removed == 3
    assert len(out) == 1
