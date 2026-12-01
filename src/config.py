"""Central configuration for the exploit-prediction project.

All paths, label-design constants and model settings live here so that the
label definition, the split windows and the training pipeline can never
silently disagree with each other.
"""
from __future__ import annotations

import os
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
RAW_DIR = DATA_DIR / "raw"
INTERIM_DIR = DATA_DIR / "interim"
PROCESSED_DIR = DATA_DIR / "processed"
SCORES_DIR = DATA_DIR / "scores"
LIVE_DIR = DATA_DIR / "live"
MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "reports"

for _p in (DATA_DIR, RAW_DIR, INTERIM_DIR, PROCESSED_DIR, SCORES_DIR, LIVE_DIR,
           MODELS_DIR, REPORTS_DIR):
    _p.mkdir(parents=True, exist_ok=True)

SEED = 42

# ---------------------------------------------------------------------------
# Label / cohort design  (see reports/label_definition.md)
# ---------------------------------------------------------------------------
COHORT_START = date(2022, 1, 1)          # KEV left-truncation fix
HORIZON_DAYS = 180                        # primary fixed-horizon label
SENSITIVITY_HORIZONS = (90, 365)
OBSERVATION_BUFFER_DAYS = 30              # KEV reporting-lag buffer
EMBARGO_DAYS = 60                         # gap between train/val and val/test
# A full year of test CVEs (~168 positives at the 180d label) gives stable
# enough confidence intervals; 180 days left only ~88 positives.
TEST_WINDOW_DAYS = 365
VAL_WINDOW_DAYS = 120
PREDICTION_WINDOW_DAYS = HORIZON_DAYS     # UI scope rule

# ---------------------------------------------------------------------------
# Data sources
# ---------------------------------------------------------------------------
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_YEAR_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_RECENT_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz"
CVEORG_API_URL = "https://cveawg.mitre.org/api/cve/{cve_id}"
CVEORG_DELTA_URL = ("https://raw.githubusercontent.com/CVEProject/"
                    "cvelistV5/main/cves/delta.json")
EPSS_CURRENT_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
EPSS_ARCHIVE_URL = "https://epss.cyentia.com/epss_scores-{date}.csv.gz"

NVD_YEARS = tuple(range(COHORT_START.year, date.today().year + 1))

# ---------------------------------------------------------------------------
# Live pipeline (scheduled ingestion -> score -> reconcile)
# ---------------------------------------------------------------------------
LIVE_LOOKBACK_DAYS = 7          # first run / manual backfill window
LIVE_REFRESH_DAYS = 2           # lastModified window for late NVD enrichment
LIVE_MAX_LOOKBACK_DAYS = 120    # NVD API hard limit per date-range query
LIVE_MAX_RECORDS = 5000         # safety cap per run (new CVEs only)
LIVE_RECENT_CACHE_HOURS = 1     # reuse the NVD recent feed for this long
LIVE_EPSS_CACHE_HOURS = 6
LIVE_KEV_CACHE_HOURS = 6
LIVE_CVEORG_CACHE_MINUTES = 15  # CVE.org delta.json refresh interval
LIVE_CVEORG_MAX = 100           # max early CVE.org records per run
LIVE_FIRST_SEEN_DAYS = 7        # first scored within this age = prospective

# ---------------------------------------------------------------------------
# Feature / model settings
# ---------------------------------------------------------------------------
VENDOR_TOP_N = 300
PRODUCT_TOP_N = 300
CWE_TOP_N = 100
# 8k TF-IDF features is plenty for short CVE descriptions and roughly halves
# histogram cost on a 4-thread CPU compared with 20k.
TFIDF_MAX_FEATURES = 8000
TFIDF_MIN_DF = 3

# Tuned on the validation slice (scripts/tune_quick.py).  Small trees and no
# class weighting beat the initial 31-leaf / scale_pos_weight setup by a wide
# margin (test PR-AUC 0.043 -> 0.107, precision@100 0.12 -> 0.26).  Early
# stopping uses AUC because average-precision on 57 validation positives is
# too noisy to stop on.
LGBM_PARAMS = dict(
    objective="binary",
    metric="auc",
    learning_rate=0.03,
    num_leaves=7,
    min_data_in_leaf=30,
    max_bin=127,
    feature_fraction=0.4,
    lambda_l2=5.0,
    scale_pos_weight=1.0,
    num_threads=3,
    verbosity=-1,
    seed=SEED,
)
LGBM_ROUNDS = 1500
LGBM_EARLY_STOP = 100

BOOTSTRAP_ROUNDS = 1000
LOVO_MIN_POSITIVES = 30
LOVO_MIN_ROWS = 500

# Near-duplicate collapsing is OFF by default.  An audit on the 2022+ cohort
# found 11,910 rows in 4,857 identical (description, vendor, product) groups,
# but they include 60 of 766 positives and many are distinct CVEs published in
# one batch advisory (e.g. nine Aruba ClearPass CVEs with the same text).
# Collapsing them would delete real vulnerabilities, so we keep all rows and
# publish the audit in reports/dedup_audit.json instead.
ENABLE_DEDUPE = False

# Decision bands are calibrated on the validation slice to hit a target
# precision; see train.py.  Stored in models/decision_bands.json.
BAND_TARGETS = {"red": 0.80, "amber": 0.50}


def snapshot_date() -> date:
    """Dataset snapshot date. Override with SNAPSHOT_DATE=YYYY-MM-DD."""
    raw = os.environ.get("SNAPSHOT_DATE")
    if raw:
        return date.fromisoformat(raw)
    return date.today()
