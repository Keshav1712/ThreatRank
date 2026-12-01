# Exploit Prediction & Patch Prioritization

**Predict which newly published CVEs will be exploited in the wild — before the
exploitation is public.**

A CVE's CVSS score tells you how bad the bug *could* be. It does not tell you
whether anyone will actually attack it. This project learns that second question
from public data:

> Given only what is knowable on the day a CVE is published, what is the
> probability it is added to CISA's Known Exploited Vulnerabilities (KEV)
> catalog within **180 days**?

The output is a ranked, calibrated worklist with per-CVE explanations — the kind
of artifact a small security team can actually use to decide what to patch first.

---

## Why this is not another CVSS wrapper

Three traps make naive versions of this project look far better than they are.
All three are handled explicitly, and the code contains tests that fail if the
leaky features reappear.

| Trap | Naive version | This project |
|---|---|---|
| **Censoring** | Label = "in KEV today". Old CVEs look risky because they had years to be caught. | Fixed 180-day horizon from publication; every CVE judged over the same window. |
| **Left-truncation** | Train on all history. KEV only starts Nov 2021, so pre-2022 "negatives" are fake. | Cohort starts **2022-01-01**. |
| **Target leakage** | Use reference counts / "Exploit" links as features. Those links exist *because* the CVE got exploited. | Reference features removed from production; a with/without ablation reports the gap. |
| **Unfair baseline** | Compare against today's EPSS scores. | EPSS baseline uses an **archived snapshot dated at the test cutoff**. |
| **Tiny-positive metrics** | Report precision@1000 with 200 positives. | `k` is capped at the number of test positives; bootstrap 95% CIs on PR-AUC and precision@k. |

Also absent by design: any age / days-since-publication feature, any KEV-derived
feature, and any feature that only exists after exploitation is known.

---

## Results

<!-- RESULTS:START -->
Snapshot **2026-11-30**, 168 test positives.

| metric | value |
|---|---|
| PR-AUC | **0.1070** (95% CI 0.0705–0.1554) |
| Brier | 0.0031 |
| ECE | 0.0007 |

Full tables, ablations and bias slices: [`reports/RESULTS.md`](reports/RESULTS.md).

<!-- RESULTS:END -->

Headline metric is **PR-AUC** (average precision) because positives are well
under 1% of the cohort. ROC-AUC is reported only as a footnote. Calibration is
Platt/sigmoid (isotonic reported as a sanity comparison). Decision bands are
chosen on the validation slice to hit target precision, never on test.

---

## Data

All sources are free and public:

| Source | Use | URL |
|---|---|---|
| NVD CVE JSON 2.0 yearly feeds | Training features (CVSS, CWE, CPE, description) | `nvd.nist.gov/feeds/json/cve/2.0/` |
| NVD CVE API 2.0 | Live incremental ingestion | `services.nvd.nist.gov/rest/json/cves/2.0` |
| NVD recent feed | Bulk fallback if the API is unavailable | `nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz` |
| CVE.org CVE Services + delta manifest | Early discovery via `delta.json`; lookup fallback for CVEs NVD has not enriched | `cveawg.mitre.org/api/cve/<id>`; `github.com/CVEProject/cvelistV5` |
| CISA KEV | Labels and live outcome reconciliation | `cisa.gov/.../known_exploited_vulnerabilities.json` |
| EPSS archive / current | Baseline; captured at prediction time | `epss.cyentia.com` |

Every **training** run is pinned to a snapshot date and writes unmodified copies
under `data/raw/<snapshot>/`, so evaluation numbers stay re-derivable even though
all three feeds change daily. Live runs use cached current feeds and an
append-only prediction ledger instead.

---

## Label definition

```
positive  ⇔  CVE added to KEV within 180 days of its NVD publication date
eligible  ⇔  at least 180 + 30 days of follow-up at the snapshot date
cohort    ⇔  published >= 2022-01-01, not Rejected
```

The extra 30 days buffer for KEV's own reporting lag. Sensitivity labels at 90
and 365 days are computed and reported alongside. Full write-up:
`reports/label_definition.md`.

---

## Pipeline

```
NVD yearly feeds ─┐
CISA KEV ─────────┼─► stream-parse (ijson) ─► fixed-horizon labels ─► dedupe
EPSS archive ─────┘                                      │
                                                         ▼
                                        temporal split: train | embargo | val | embargo | test
                                                         │
                                                         ▼
                     features (CVSS vector, CWE, CPE vendor/product, TF-IDF,
                     exploit-keyword flags, cvss_missing)  ─► LightGBM
                                                         │
                              Platt calibration ─► decision bands ─► TreeSHAP
                                                         │
                        ┌────────────────────────────────┼───────────────────┐
                        ▼                                ▼                   ▼
                 reports/ (CSV, PNG)            FastAPI  /score        Streamlit dashboard
```

---

## Live pipeline (new CVEs, continuously)

The model is frozen; the live path is **ingestion + scoring + outcome
reconciliation**, not retraining.

```
NVD API (publication window) ────┐
NVD recent feed (fallback) ──────┼─► normalise/dedupe ─► frozen model ─► bands
CVE.org delta (early discovery) ─┘                          │
EPSS current ───────────────────────────────► capture at prediction
                                                            │
                                                            ▼
                              data/scores/predictions.jsonl  (first score, append-only)
                              data/scores/cve_scores.jsonl   (latest view for UI/API)
                              data/scores/reconciled.jsonl   (KEV outcome per prediction)
                                                            │
                                                            ▼
                                         reports/prospective.{json,md}
```

* **Sources.** NVD REST API is primary. If it is rate-limited or down, the NVD
  recent bulk feed is used. CVE.org's public `delta.json` surfaces CNA-published
  CVEs before NVD enrichment (scored provisionally), and the CVE.org API is a
  third lookup path for CVEs NVD has not published yet.
* **Prospective integrity.** The first prediction per `(cve_id, model_version)`
  is append-only. Later NVD enrichment updates the *latest* view and is logged in
  `revisions.jsonl`, but the outcome report always uses the first probability.
* **EPSS at prediction.** Each run captures the current EPSS score and date, so
  the eventual model-vs-EPSS comparison uses the same information set rather than
  today's EPSS against an old prediction.
* **Outcome reconciliation.** KEV is checked after each run. A CVE is a negative
  only after 180 days + the 30-day KEV buffer; before that it is `pending`, never
  silently counted as a negative.
* **Schedules.** GitHub Actions every 6 hours, or Windows Task Scheduler via
  `scripts/register_task.ps1`. Both call the same CLI.

```powershell
# one live cycle (also what the schedulers run)
.\.venv\Scripts\python.exe scripts\update_cves.py

# first run / manual catch-up
.\.venv\Scripts\python.exe scripts\update_cves.py --lookback-days 14

# historical backfill (max 120 days; marked "backfill"; does not advance the cursor)
.\.venv\Scripts\python.exe scripts\update_cves.py --backfill-days 120

# reconcile/report without fetching
.\.venv\Scripts\python.exe scripts\reconcile_prospective.py
.\.venv\Scripts\python.exe scripts\report_prospective.py

# local Windows scheduler (every 6 hours)
powershell -ExecutionPolicy Bypass -File scripts\register_task.ps1 -RunNow
```

The bootstrap run covered CVEs published **2026-11-24 → 2026-12-01**: 3,887
scored, 13 amber, 0 red, 1 already-positive KEV outcome, 3,886 pending maturity.
It includes one CVE surfaced by CVE.org's delta feed on publication day, before
NVD enrichment.
The prospective report stays explicitly "not yet estimable" until rows mature.
Full operations guide: `docs/LIVE_PIPELINE.md`. Full project document:
`docs/PROJECT_DOCUMENTATION.pdf` (Markdown/HTML sources beside it).

---

## Repo layout

```
src/
  config.py        paths, label constants, model params
  fetch.py         pinned snapshot downloads
  nvd_parse.py     streaming NVD JSON -> flat records
  labels.py        fixed-horizon labels, cohort + buffer rules
  features.py      feature builder (fit/transform/save), dedupe
  split.py         temporal split with embargo
  train.py         LightGBM, Platt/isotonic calibration, decision bands
  evaluate.py      PR-AUC, capped precision@k, Brier, ECE, bootstrap CIs
  experiments.py   bias slices, ablations, leave-one-vendor-out
  explain.py       native TreeSHAP per-CVE reasons
  predict.py       frozen-model inference + prediction-window scope rule
  lookup.py        local dataset -> NVD API -> CVE.org fallback
  cveorg.py        CVE JSON 5.0 parser/lookup, delta.json discovery
  live.py          incremental windows, EPSS capture, ledger, KEV reconciliation
scripts/
  build_dataset.py fetch + parse + label -> data/processed/cve_dataset.parquet
  train_model.py   train + evaluate + persist models/ and reports/
  update_cves.py   scheduled job: ingest -> score -> reconcile -> report
  reconcile_prospective.py  KEV outcomes only
  report_prospective.py     rebuild reports/prospective.{json,md}
  register_task.ps1         Windows Task Scheduler registration
  run_update.ps1            logging wrapper used by the Windows task
  score_cve.py     CLI for a single CVE
api/main.py        FastAPI (/health, /score, /cve/{id}, /latest, /prospective,
                   /pipeline/status, /sources, /ranked)
app/Home.py        Streamlit dashboard
data/scores/       predictions.jsonl, cve_scores.jsonl, reconciled.jsonl,
                   revisions.jsonl
data/live/         state.json + re-downloadable caches
tests/             40 tests covering labels, features, metrics, SHAP, live ledger
.github/workflows/update_cves.yml
```

---

## Quickstart

```powershell
# 1. environment
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. data (downloads ~130 MB of NVD feeds, then parses)
.\.venv\Scripts\python.exe scripts\build_dataset.py

# 3. train + evaluate
.\.venv\Scripts\python.exe scripts\train_model.py

# 4. dashboard
.\.venv\Scripts\streamlit.exe run app\Home.py

# 5. API (separate terminal)
.\.venv\Scripts\uvicorn.exe api.main:app --port 8000

# 6. live cycle (new CVEs -> ledger -> KEV reconciliation)
.\.venv\Scripts\python.exe scripts\update_cves.py --lookback-days 7
```

Optional: pin a snapshot with `$env:SNAPSHOT_DATE="2026-11-30"`.

Score one CVE from the CLI:

```powershell
.\.venv\Scripts\python.exe scripts\score_cve.py CVE-2024-3400
```

---

## Deployment

* **Dashboard:** Streamlit Community Cloud, entry point `app/Home.py`. Commit
  `models/` so the app can load the frozen model without retraining.
* **Scheduled scoring:** `.github/workflows/update_cves.yml` runs every 6 hours
  with a `concurrency` group, runs the incremental ingestion/scoring/reconcile
  cycle, and commits `data/scores/`, `data/live/state.json`, and the prospective
  report. It starts running once the repository is on GitHub. Add `NVD_API_KEY`
  as a repo secret to raise the NVD rate limit.
* **Local scheduler:** `scripts/register_task.ps1` registers the same cycle with
  Windows Task Scheduler (default every 6 hours), logging to
  `reports/scheduler.log`.
* **API:** any container host (Render/Fly/Cloud Run). The model is CPU-only and
  small; no GPU required. `/latest`, `/prospective`, and `/pipeline/status`
  serve the live ledger.

The public claim is deliberately narrow: *"scores refresh every 6 hours via a
scheduled job"* — not "real-time" and not "always-on".

---

## Hardware

Runs on a 4-core / 8 GB laptop with no GPU. The design choices reflect that:

* NVD feeds are stream-parsed with `ijson`; a full feed is never materialised as
  Python objects.
* TF-IDF is capped at 8,000 features and kept sparse; `.toarray()` is never called.
* LightGBM uses `num_threads=3`, `max_bin=127`, and `min_data_in_leaf=30`.
* SHAP comes from LightGBM's native `pred_contrib=True` — no extra `shap`
  dependency, no GPU.

Expected timings on this machine: dataset build 10–30 min (mostly NVD parsing),
model training 3–5 min, full evaluation with ablations 10–20 min.

---

## Limitations (read these)

1. **KEV reporting lag.** `dateAdded` is when CISA catalogued a CVE, not when it
   was first exploited. Labels are a conservative lower bound; the 30-day buffer
   mitigates but does not eliminate this.
2. **KEV curation bias.** KEV over-represents popular vendors and high-profile
   bugs. The model will inherit some of that. Per-vendor slices, a no-vendor
   ablation, and leave-one-vendor-out (only for vendors with ≥30 positives) are
   reported to quantify it.
3. **NVD enrichment backlog.** Recent CVEs often lack CVSS/CPE. They are not
   dropped; they get `cvss_missing=1` and are flagged *provisional*.
4. **This does not beat EPSS.** EPSS is a strong, well-funded baseline and is
   reported honestly at the test cutoff. Any claim of superiority would need a
   proper head-to-head on identical rows and is not made here.
5. **Prediction window.** Scores are only meaningful for CVEs within 180 days of
   publication. Outside that window the UI says so and refuses to give a
   confident verdict.
6. **Frozen first prediction.** A score is computed from publication-time
   information. NVD enrichment can re-score the *display* view, but the first
   prediction is immutable and is what the prospective report uses. It answers
   "how risky did this look when it came out", which is the decision point for
   patching.
7. **Leave-one-vendor-out approximation.** The TF-IDF vectoriser is shared with
   the full model for speed; only the booster is retrained. Noted in the report.
8. **Near-duplicate CVEs are kept, not collapsed.** An audit found 11,910 rows
   in 4,857 identical (description, vendor, product) groups, but they contain
   60 of 766 positives and many are distinct CVEs from batch advisories (nine
   Aruba ClearPass CVEs share one advisory text). Naive dedupe would delete
   real vulnerabilities, so the audit is reported and all rows are retained.
9. **Live outcomes are pending.** The bootstrap feed has 1 known positive and
   3,886 pending; no prospective PR-AUC can be claimed until the 180 + 30 day
   windows mature. The report says "not yet estimable" rather than inventing a
   number.

---

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest tests -q
```

40 tests cover: horizon math, cohort/rejected filtering, observation buffer,
KEV-before-publication clamp, absence of leaky features, `cvss_missing`, dedupe
behaviour, capped precision@k, ECE bounds, bootstrap ordering, threshold
selection, incremental-window overlap/clamping, first-prediction immutability,
latest-view preservation, EPSS parsing/join, CVE.org JSON 5.0 parsing, CVE.org
delta filtering, mixed NVD/CVE.org timestamp parsing, and positive/negative/
pending reconciliation (including "pending is not negative").

---

## Reproducibility

* Every download is content-addressed by snapshot date under `data/raw/`.
* `reports/dataset_manifest.json` records row counts, dedupe removals, label
  counts per horizon, and the NVD enrichment backlog at snapshot time.
* `models/model_meta.json` records the exact split windows, feature list, and
  test metrics used by the dashboard and API.
