"""Streamlit dashboard for exploit prediction & patch prioritization.

Run:  streamlit run app/Home.py
"""
from __future__ import annotations

import json
import os
import sys
from datetime import date
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src import config  # noqa: E402
from src.live import (  # noqa: E402
    PIPELINE_LOG,
    PROSPECTIVE_JSON,
    STATE_PATH,
    load_state,
    read_jsonl,
)
from src.lookup import get_cve, load_dataset  # noqa: E402
from src.predict import (  # noqa: E402
    BAND_LABELS,
    BAND_MEANINGS,
    Scorer,
    severity_from_cvss,
)

st.set_page_config(page_title="ThreatRank", layout="wide",
                   initial_sidebar_state="collapsed")

# Streamlit Cloud exposes secrets through st.secrets, not environment
# variables. Bridge the optional NVD key so src.lookup can see it.
# load_if_toml_exists() avoids Streamlit's "No secrets files found" error box
# when running locally without a secrets.toml.
try:
    if (st.secrets.load_if_toml_exists() and
            "NVD_API_KEY" in st.secrets):
        os.environ.setdefault("NVD_API_KEY", str(st.secrets["NVD_API_KEY"]))
except Exception:  # malformed secrets file; live lookup still works
    pass

# These describe KEV probability, not severity.  A CVSS 9.8 CVE can sit in the
# green band; the UI must say "low KEV probability", never "low risk".
BAND_LABEL = BAND_LABELS
BAND_MEANING = BAND_MEANINGS
BAND_SHORT = {"red": "High", "amber": "Elevated", "green": "Low",
              "out_of_window": "Out"}

BASE_CSS = """
<style>
[data-testid="stToolbar"],
[data-testid="stDecoration"],
[data-testid="stStatusWidget"],
[data-testid="stHeaderActionElements"],
#MainMenu,
footer { display: none !important; }

[data-testid="stAppViewBlockContainer"] {
  max-width: 1180px;
  padding-top: 2.2rem;
}
h1 { font-size: 2rem !important; font-weight: 650 !important;
     letter-spacing: -0.02em; }
h2 { font-size: 1.35rem !important; font-weight: 600 !important; }
h3 { font-size: 1.1rem !important; font-weight: 600 !important; }
[data-testid="stMetricValue"] { font-size: 1.75rem !important; }

.band { font-weight: 600; }
.band-red { color: #ef4444; }
.band-amber { color: #f59e0b; }
.band-green { color: #22c55e; }
.band-out_of_window { color: #9ca3af; }
</style>
"""

LIGHT_CSS = """
<style>
html, body, .stApp, [data-testid="stAppViewContainer"] {
  background-color: #ffffff !important;
  color: #1f2937 !important;
}
[data-testid="stHeader"] { background-color: rgba(255,255,255,0.92) !important; }
[data-testid="stSidebar"] {
  background-color: #f8fafc !important;
  border-right: 1px solid #e5e7eb !important;
}
[data-testid="stSidebar"] * { color: #1f2937 !important; }
h1, h2, h3, h4, h5, h6 { color: #0f172a !important; }
p, span, label, li { color: #1f2937; }
[data-testid="stCaptionContainer"], .stCaption { color: #6b7280 !important; }
[data-testid="stMetricValue"] { color: #0f172a !important; }
[data-testid="stMetricLabel"] { color: #6b7280 !important; }
a { color: #1d4ed8 !important; }

.stButton > button,
[data-testid="stDownloadButton"] > button {
  background-color: #111827 !important;
  color: #ffffff !important;
  border: 1px solid #111827 !important;
  border-radius: 8px !important;
}
.stButton > button *,
[data-testid="stDownloadButton"] > button * { color: #ffffff !important; }
.stButton > button[kind="primary"] {
  background-color: #e5484d !important;
  border-color: #e5484d !important;
}
.stButton > button[kind="primary"]:hover {
  background-color: #cf3d42 !important;
  border-color: #cf3d42 !important;
}
.stButton > button:hover,
[data-testid="stDownloadButton"] > button:hover {
  background-color: #1f2937 !important;
  border-color: #1f2937 !important;
}
input::placeholder, textarea::placeholder { color: #9ca3af !important; }

input, textarea,
[data-baseweb="input"], [data-baseweb="textarea"],
[data-baseweb="select"] > div {
  background-color: #ffffff !important;
  color: #111827 !important;
  border-color: #d1d5db !important;
}
[data-baseweb="tag"] {
  background-color: #e5e7eb !important;
  color: #111827 !important;
}
[data-baseweb="tab"] { color: #6b7280 !important; }
[data-baseweb="tab"][aria-selected="true"] { color: #111827 !important; }

[data-testid="stExpander"] {
  background-color: #ffffff !important;
  border: 1px solid #e5e7eb !important;
  border-radius: 8px !important;
}
[data-testid="stExpander"] summary { color: #111827 !important; }
[data-testid="stExpander"] [data-testid="stExpanderDetails"] {
  background-color: #ffffff !important;
  color: #1f2937 !important;
}
[data-testid="stExpander"] [data-testid="stJson"] {
  background-color: #f3f4f6 !important;
  color: #111827 !important;
}
[data-testid="stExpander"] [data-testid="stJson"] * {
  background-color: transparent !important;
  color: #111827 !important;
}
[data-testid="stAlert"] {
  background-color: #f3f4f6 !important;
  color: #111827 !important;
  border: 1px solid #e5e7eb !important;
}
[data-testid="stAlert"] * { color: #111827 !important; }
code, pre { background-color: #f3f4f6 !important; color: #111827 !important; }
[data-testid="stFileUploader"] section {
  background-color: #f9fafb !important;
  border-color: #d1d5db !important;
}
hr { border-color: #e5e7eb !important; }

/* The data grid is a canvas; invert it to match the light shell. */
[data-testid="stDataFrame"] { filter: invert(1) hue-rotate(180deg); }

.band-red { color: #dc2626 !important; }
.band-amber { color: #b45309 !important; }
.band-green { color: #15803d !important; }
.band-out_of_window { color: #6b7280 !important; }
</style>
"""


def inject_theme(light: bool) -> None:
    st.markdown(BASE_CSS + (LIGHT_CSS if light else ""), unsafe_allow_html=True)


@st.cache_resource(show_spinner="Loading model...")
def load_scorer() -> Scorer:
    return Scorer.load()


@st.cache_data(show_spinner=False)
def load_report_csv(name: str) -> pd.DataFrame | None:
    path = config.REPORTS_DIR / name
    if not path.exists() or path.stat().st_size == 0:
        return None
    try:
        return pd.read_csv(path)
    except pd.errors.EmptyDataError:
        return None


@st.cache_data(show_spinner=False)
def load_meta() -> dict:
    path = config.MODELS_DIR / "model_meta.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


@st.cache_data(ttl=120, show_spinner=False)
def load_latest_feed() -> pd.DataFrame:
    rows = read_jsonl(config.SCORES_DIR / "cve_scores.jsonl")
    return pd.DataFrame(rows) if rows else pd.DataFrame()


@st.cache_data(ttl=120, show_spinner=False)
def load_prospective() -> dict | None:
    if not PROSPECTIVE_JSON.exists():
        return None
    try:
        return json.loads(PROSPECTIVE_JSON.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


@st.cache_data(ttl=60, show_spinner=False)
def load_pipeline_status() -> dict:
    runs = read_jsonl(PIPELINE_LOG)
    return {
        "state": load_state(STATE_PATH),
        "last_run": runs[-1] if runs else None,
        "runs_recorded": len(runs),
    }


@st.cache_data(show_spinner=False)
def dataset_overview() -> dict | None:
    df = load_dataset()
    if df.empty:
        return None
    eligible = df[df["eligible"]]
    positives = df[df["label"] == 1]
    return {
        "rows": int(len(df)),
        "positives": int(len(positives)),
        "eligible_rows": int(len(eligible)),
        "eligible_positives": int(eligible["label"].sum()),
        "cvss_missing_pct": round(float(df["cvss_base"].isna().mean() * 100), 2),
        "first": str(df["published"].min().date()),
        "last": str(df["published"].max().date()),
        "top_vendors": positives["vendor"].fillna("unknown").value_counts().head(10),
    }


def band_chip(band: str) -> str:
    label = BAND_LABEL.get(band, band)
    return f'<span class="band band-{band}">{label}</span>'


def render_result(result: dict) -> None:
    severity = result.get("severity")
    cvss = result.get("cvss_base")
    left, mid, right = st.columns(3)
    left.metric("KEV probability", f"{result['probability'] * 100:.1f}%")
    mid.metric("Band", BAND_SHORT.get(result["band"], result["band"]))
    right.metric("Days old",
                 result["days_since_publish"] if result["days_since_publish"] is not None else "—")

    st.caption(BAND_MEANING.get(result["band"], ""))
    st.markdown(f"**Verdict:** {result['verdict']}")
    if cvss is not None and severity:
        st.markdown(f"**Severity:** CVSS {cvss:.1f} — {severity.title()} "
                    f"*(separate from KEV probability)*")

    for warning in result.get("warnings", []):
        if warning["code"] == "high_severity_low_kev":
            st.warning(warning["message"])
        elif warning["code"] in ("no_cpe", "no_cvss"):
            st.info(warning["message"])
        elif warning["code"] == "out_of_window":
            st.warning(warning["message"])

    st.caption(f"Data completeness: **{result.get('data_completeness', '—')}** · "
               f"score confidence: **{result.get('confidence', '—')}**")

    reasons = pd.DataFrame(result["reasons"])
    if len(reasons):
        reasons = reasons[["label", "direction", "shap"]].rename(columns={
            "label": "signal", "direction": "effect", "shap": "contribution",
        })
        st.markdown("**Why this score** (TreeSHAP contributions)")
        st.dataframe(reasons, use_container_width=True, hide_index=True)


def tab_search(scorer: Scorer) -> None:
    st.subheader("Score a CVE")
    cve_id = st.text_input("CVE ID", placeholder="CVE-2024-3400").strip().upper()
    allow_live = st.checkbox("Allow live NVD lookup", value=True)

    if st.button("Score", type="primary") and cve_id:
        with st.spinner("Looking up and scoring..."):
            record = get_cve(cve_id, allow_network=allow_live)
        if record is None:
            st.error(f"{cve_id} was not found locally or on NVD.")
            return
        result = scorer.score_record(record)
        st.markdown(f"### {cve_id} — {band_chip(result['band'])}",
                    unsafe_allow_html=True)
        render_result(result)
        with st.expander("CVE record used for scoring"):
            show = {k: record.get(k) for k in
                    ("published", "vuln_status", "cvss_base", "cwe", "vendor",
                     "product", "cpe_count", "source")}
            st.json(show)


def tab_rank(scorer: Scorer) -> None:
    st.subheader("Rank a list of CVEs")
    st.caption("Upload a CSV with a `cve_id` column, or paste IDs (one per line).")
    uploaded = st.file_uploader("CSV", type=["csv"])
    text = st.text_area("Or paste CVE IDs", height=120, placeholder="CVE-2024-3400\nCVE-2023-44487")

    ids: list[str] = []
    if uploaded is not None:
        df = pd.read_csv(uploaded)
        col = next((c for c in df.columns if c.lower() in ("cve_id", "cve", "id")), df.columns[0])
        ids = df[col].dropna().astype(str).str.upper().tolist()
    elif text.strip():
        ids = [line.strip().upper() for line in text.splitlines() if line.strip()]

    if st.button("Rank", type="primary") and ids:
        dataset = load_dataset()
        found, missing = [], []
        for cve in dict.fromkeys(ids):
            hit = dataset[dataset["cve_id"].str.upper() == cve] if not dataset.empty else dataset
            if len(hit):
                found.append(hit.iloc[0].to_dict())
            else:
                missing.append(cve)
        if not found:
            st.error("None of those CVEs are in the local dataset. "
                     "Use the single-CVE tab for live lookup.")
            return
        with st.spinner(f"Scoring {len(found)} CVEs..."):
            results = scorer.score_records(found)
        table = pd.DataFrame([{
            "cve_id": r["cve_id"],
            "probability": round(r["probability"], 4),
            "band": BAND_LABEL.get(r["band"], r["band"]),
            "cvss": r.get("cvss_base"),
            "severity": (r.get("severity") or "—").title(),
            "confidence": r.get("confidence", "—"),
            "in_window": r["in_window"],
            "days_since_publish": r["days_since_publish"],
            "verdict": r["verdict"],
        } for r in results]).sort_values("probability", ascending=False)
        st.dataframe(table, use_container_width=True, hide_index=True)
        if missing:
            st.info(f"Not in local dataset ({len(missing)}): {', '.join(missing[:20])}")


def tab_live() -> None:
    st.subheader("Live scored feed")
    st.caption(
        "Newly published CVEs scored by the frozen model. First predictions are "
        "append-only; later NVD enrichment updates this view but not the "
        "prospective ledger."
    )
    df = load_latest_feed()
    if df.empty:
        st.info("No scored feed yet.")
        st.code("python scripts/update_cves.py --lookback-days 7", language="powershell")
        st.caption(
            "Scheduled by GitHub Actions every 6 hours "
            "(`.github/workflows/update_cves.yml`). The workflow only runs once "
            "the repository is pushed."
        )
        return

    last = df["scored_at"].max() if "scored_at" in df else "unknown"
    model = "—"
    if "model_version" in df and df["model_version"].notna().any():
        model = str(df["model_version"].dropna().iloc[0])
    st.caption(f"{len(df):,} CVEs in the ledger · last score {last} · "
               f"model {model} · cadence: every 6 hours")

    counts = df["band"].value_counts() if "band" in df else pd.Series(dtype=int)
    cols = st.columns(4)
    for col, band in zip(cols, ["red", "amber", "green", "out_of_window"]):
        col.metric(BAND_SHORT[band], int(counts.get(band, 0)))

    bands = st.multiselect("Band", ["red", "amber", "green", "out_of_window"],
                           default=["red", "amber"])
    c1, c2 = st.columns([2, 1])
    query = c1.text_input("Filter CVE / vendor / product", "")
    min_prob = c2.slider("Min probability", 0.0, 1.0, 0.0, 0.01)

    view = df.copy()
    if bands and "band" in view:
        view = view[view["band"].isin(bands)]
    if query.strip():
        needle = query.strip().lower()
        haystack = view.reindex(
            columns=["cve_id", "vendor", "product"]).fillna("").astype(str)
        view = view[haystack.apply(
            lambda row: needle in " ".join(row).lower(), axis=1)]
    if "probability" in view:
        view = view[pd.to_numeric(view["probability"], errors="coerce")
                    >= min_prob]
    sort = st.radio("Sort", ["Highest risk", "Most recent"], horizontal=True)
    if "probability" in view and sort == "Highest risk":
        view = view.sort_values("probability", ascending=False)
    elif "scored_at" in view:
        view = view.sort_values("scored_at", ascending=False)

    view = view.copy()
    if "cve_id" in view:
        view["nvd"] = "https://nvd.nist.gov/vuln/detail/" + view["cve_id"].astype(str)

    # Recompute display fields instead of trusting stored verdicts: the ledger
    # keeps first-prediction text forever, and old rows used the misleading
    # "Low risk" label for low KEV probability.
    view["kev_band"] = (view["band"].map(BAND_SHORT).fillna(view["band"])
                        if "band" in view else "")
    if "cvss_base" in view:
        view["severity"] = view["cvss_base"].apply(severity_from_cvss)
    else:
        view["severity"] = None
    view["severity"] = view["severity"].fillna("—").astype(str).str.title()

    def review_flag(row) -> str:
        severity = str(row.get("severity", "")).lower()
        if row.get("band") == "green" and severity in ("high", "critical"):
            return "⚠️ high severity / low KEV"
        try:
            no_cpe = int(row.get("cpe_count") or 0) == 0
        except (TypeError, ValueError):
            no_cpe = True
        return "low confidence (no CPE)" if no_cpe else ""

    view["review_flag"] = view.apply(review_flag, axis=1)

    keep = [c for c in (
        "cve_id", "probability", "kev_band", "cvss_base", "severity",
        "review_flag", "epss", "epss_percentile", "vendor", "product",
        "published", "days_since_publish", "provisional", "first_scored_at",
        "scored_at", "nvd") if c in view]
    view = view[keep]
    st.dataframe(
        view, use_container_width=True, hide_index=True,
        column_config={
            "probability": st.column_config.NumberColumn(
                "KEV prob.", format="%.4f"),
            "kev_band": "KEV band",
            "cvss_base": st.column_config.NumberColumn("CVSS", format="%.1f"),
            "severity": "Severity",
            "review_flag": "Review flag",
            "epss": st.column_config.NumberColumn(format="%.4f"),
            "epss_percentile": st.column_config.NumberColumn(format="%.2f"),
            "nvd": st.column_config.LinkColumn(display_text="NVD"),
        },
    )
    st.download_button(
        "Download filtered CSV", view.to_csv(index=False).encode("utf-8"),
        file_name="live_cve_scores.csv", mime="text/csv")

    with st.expander("Pipeline health"):
        st.json(load_pipeline_status())

    with st.expander("Prospective outcomes (180-day label)"):
        report = load_prospective()
        if report is None:
            st.info("No prospective report yet. It is written after the first "
                    "scheduled run.")
        else:
            a, b, c = st.columns(3)
            a.metric("Matured", f"{report.get('matured', 0):,}")
            b.metric("Pending", f"{report.get('pending', 0):,}")
            c.metric("In ledger", f"{report.get('total_predictions', 0):,}")
            if report.get("pending_earliest_mature"):
                st.caption(f"Next outcome matures {report['pending_earliest_mature']} "
                           f"(180 days + 30-day KEV buffer).")
            groups = report.get("groups") or {}
            if not groups:
                st.info("No outcomes have matured yet. A CVE published today "
                        "becomes a mature negative only after 210 days.")
            else:
                table = pd.DataFrame([
                    {"group": name, **{k: v for k, v in item.items()
                                       if k not in ("epss_comparison",)}}
                    for name, item in groups.items()
                ])
                st.dataframe(table, use_container_width=True, hide_index=True)
                paired = {name: item["epss_comparison"]
                          for name, item in groups.items()
                          if item.get("epss_comparison")}
                if paired:
                    st.markdown("**Model vs EPSS on paired matured rows**")
                    rows = []
                    for name, comp in paired.items():
                        rows.append({
                            "group": name, "n": comp["n"],
                            "model_pr_auc": comp["model"].get("pr_auc"),
                            "epss_pr_auc": comp["epss"].get("pr_auc"),
                            "model_brier": comp["model"].get("brier"),
                            "epss_brier": comp["epss"].get("brier"),
                        })
                    st.dataframe(pd.DataFrame(rows), use_container_width=True,
                                 hide_index=True)


def tab_analytics() -> None:
    st.subheader("Model evaluation")
    meta = load_meta()
    if meta:
        metrics = meta.get("metrics", {})
        cols = st.columns(4)
        cols[0].metric("Test PR-AUC", f"{metrics.get('pr_auc', 0):.3f}")
        cols[1].metric("Test positives", f"{metrics.get('positives', 0):,}")
        cols[2].metric("Brier", f"{metrics.get('brier', 0):.4f}")
        cols[3].metric("ECE", f"{metrics.get('ece', 0):.4f}")
        st.caption(f"Snapshot {meta.get('snapshot')} · "
                   f"train {meta.get('train_rows', 0):,} / "
                   f"val {meta.get('val_rows', 0):,} / "
                   f"test {meta.get('test_rows', 0):,} rows")

    for title, name in [
        ("Headline comparison", "eval_table.csv"),
        ("Calibration (Platt vs isotonic)", "calibration_comparison.csv"),
        ("Leakage ablation", "leakage_ablation.csv"),
        ("Leave-one-vendor-out", "lovo.csv"),
    ]:
        table = load_report_csv(name)
        if table is not None:
            st.markdown(f"**{title}**")
            st.dataframe(table, use_container_width=True, hide_index=True)

    img_cols = st.columns(2)
    for col, (name, caption) in zip(img_cols, [
        ("pr_curve.png", "Precision-recall (test)"),
        ("calibration.png", "Reliability diagram"),
    ]):
        path = config.REPORTS_DIR / name
        if path.exists():
            col.image(str(path), caption=caption)

    slices = load_report_csv("bias_slices.csv")
    if slices is not None:
        st.markdown("**Bias slices (vendor / CWE, top 200 by size)**")
        st.dataframe(slices.head(200), use_container_width=True, hide_index=True)


def tab_about() -> None:
    st.subheader("What this model does — and does not do")
    st.markdown(
        """
**Question:** will this CVE be added to CISA KEV within **180 days** of publication?

**Severity is not the target.** CVSS measures how bad a vulnerability could be.
This model measures how likely it is to be *exploited in the wild*. They often
disagree: many CVSS 9.8 CVEs are never exploited, and some CVSS 7.x CVEs are.
The bands therefore say **high / elevated / low KEV probability**, not
"high / low risk". A critical-severity CVE in the green band gets a manual-review
flag instead of being called harmless.

**Data completeness.** Newly published CVEs often have no CPE, vendor, or CWE yet.
Those fields are strong model inputs, so a score with missing enrichment is
marked **low confidence** and should be re-checked after NVD catches up.

**Label design.** Fixed horizon, not "in KEV today". Every CVE is judged over the
same window, so the model cannot learn "old = risky". Cohort starts 2022-01-01
because KEV only exists from Nov 2021 (left-truncation). A CVE needs 180 + 30 days
of follow-up before it can be called a negative (KEV reporting lag).

**Leakage controls.**
- No age / days-since-publish feature.
- No KEV-derived feature.
- No reference-count or exploit-link feature (those appear *because* a CVE got
  exploited). The with/without ablation is reported above so you can see the gap.
- 60-day embargo between train/val and val/test.
- EPSS baseline uses an archived snapshot dated at the test cutoff, never today's
  scores.

**Honest limitations.**
- The model does **not** claim to beat EPSS. EPSS is a strong baseline and is
  reported alongside.
- KEV is curated and skews toward popular vendors; per-vendor slices and a
  no-vendor ablation quantify that bias.
- Recent CVEs may be unenriched (no CVSS/CPE/vendor). They are kept, flagged
  *provisional* or *low confidence*, and re-scored as NVD enrichment arrives.
- Scores are only meaningful inside the 180-day window after publication.
        """
    )


def main() -> None:
    light_mode = bool(st.session_state.get("light_mode", False))
    inject_theme(light_mode)

    title_col, theme_col = st.columns([5, 2])
    with title_col:
        st.title("ThreatRank")
        st.caption("CVE → probability of CISA KEV entry within 180 days of publication")
    with theme_col:
        st.toggle("Light mode", value=light_mode, key="light_mode",
                  help="Switch between dark and light appearance")

    try:
        scorer = load_scorer()
    except Exception as exc:  # noqa: BLE001
        st.warning("The model is not trained yet — showing the dataset that will feed it.")
        st.caption(f"({exc})")
        overview = dataset_overview()
        if not overview:
            st.error("No dataset found. Run `python scripts/build_dataset.py` first.")
            return
        cols = st.columns(4)
        cols[0].metric("CVE records", f"{overview['rows']:,}")
        cols[1].metric("KEV positives (180d)", f"{overview['positives']:,}")
        cols[2].metric("Eligible rows", f"{overview['eligible_rows']:,}")
        cols[3].metric("CVSS missing", f"{overview['cvss_missing_pct']:.1f}%")
        st.caption(f"Published range: {overview['first']} → {overview['last']}")
        st.markdown("**Top vendors among KEV positives**")
        st.bar_chart(overview["top_vendors"])
        st.info("Training is running now. Refresh this page when it finishes to use the model.")
        return

    with st.sidebar:
        st.header("Model")
        st.write(f"Snapshot: `{scorer.meta.get('snapshot', '—')}`")
        st.write(f"PR-AUC: `{scorer.meta.get('metrics', {}).get('pr_auc', float('nan')):.3f}`")
        st.write(f"Features: `{scorer.meta.get('n_features', '—')}`")
        st.divider()
        st.write("**KEV-probability bands**")
        st.markdown(f"{band_chip('red')} ≥ `{scorer.bands['red']:.3f}`",
                    unsafe_allow_html=True)
        st.markdown(f"{band_chip('amber')} ≥ `{scorer.bands['amber']:.3f}`",
                    unsafe_allow_html=True)

    tabs = st.tabs(["Search", "Rank list", "Live feed", "Analytics", "About"])
    with tabs[0]:
        tab_search(scorer)
    with tabs[1]:
        tab_rank(scorer)
    with tabs[2]:
        tab_live()
    with tabs[3]:
        tab_analytics()
    with tabs[4]:
        tab_about()


if __name__ == "__main__":
    main()
