# ThreatRank

**CVE exploit prediction & patch prioritization**

## Complete Project Documentation

**Version:** 1.0  
**Document date:** 2026-12-02  
**Dataset snapshot:** 2026-11-30  
**Author:** Project team  
**Status:** Trained, evaluated, locally runnable; cloud deployment pending

---

[TOC]

---

## 1. Executive Summary

This project predicts whether a newly published CVE will be added to the
**CISA Known Exploited Vulnerabilities (KEV)** catalog within **180 days** of its
NVD publication date. The output is a calibrated, ranked worklist with per-CVE
explanations, delivered through a Streamlit dashboard and a FastAPI service.

The core question is deliberately narrow and dated:

> Given only what is knowable on the day a CVE is published, what is the
> probability it is added to CISA KEV within 180 days?

The project is built as an *honest ML system*, not a leaderboard entry. Its main
contributions are the label design, leakage controls, temporal validation,
calibration, and the explicit reporting of negative results.

It is also a complete operational loop: a scheduled live pipeline ingests new
CVEs from the NVD API (with the NVD recent feed and CVE.org's delta feed as
fallbacks/discovery paths),
captures EPSS at prediction time, appends first predictions to an immutable
ledger, and later reconciles them against CISA KEV. Pending outcomes are never
silently counted as negatives.

### Headline results (test window 2025-05-04 to 2026-05-04)

| Metric | Value |
|---|---|
| Test rows | 51,279 |
| Test positives | 168 (0.33% base rate) |
| **PR-AUC** | **0.1070** (95% CI 0.0705–0.1554) |
| ROC-AUC (footnote only) | 0.9107 |
| Brier score | 0.0031 |
| Expected Calibration Error | 0.0007 |
| Precision@100 | 0.26 (26 of top 100 are positives) |
| Red-band precision | 0.0798 (56 TP, 646 FP at threshold 0.0599) |
| EPSS at test cutoff | **0.2570** (stronger than this model) |

**The model does not beat EPSS.** That result is reported openly and is one of
the project's most important findings.

---

## 2. Problem Statement

CVSS answers "how bad could this bug be?" It does not answer "will anyone
actually exploit it?" Security teams cannot patch everything immediately, so
they need a ranked, defensible list of what to fix first.

Naive versions of this project fail in four predictable ways:

| Trap | Naive approach | This project |
|---|---|---|
| Censoring | Label = "in KEV today". Old CVEs look risky because they had years to be caught. | Fixed 180-day horizon from publication. Every CVE judged over the same window. |
| Left-truncation | Train on all history. KEV only starts Nov 2021, so pre-2022 negatives are fake. | Cohort starts 2022-01-01. |
| Target leakage | Use reference counts or exploit links as features. Those exist *because* exploitation happened. | Reference/exploit-link features excluded from production; an ablation measures the inflation. |
| Unfair baseline | Compare against today's EPSS. | EPSS baseline uses an archived snapshot dated at the test cutoff. |

Also excluded by design: any age / days-since-publication feature, any
KEV-derived feature, and any feature that only exists after exploitation is
known.

---

## 3. Research Questions

1. Can a model trained on CVEs published through 2024 rank CVEs published in
   2025–2026 by their probability of KEV entry within 180 days?
2. How much does performance inflate if leaky reference/exploit-link features
   are admitted?
3. Does the model add value over EPSS on identical rows and an identical cutoff?
4. How does performance vary by vendor and weakness type, and how much does the
   model rely on vendor fame?
5. What data-quality problems (KEV lag, NVD enrichment backlog, near-duplicates)
   affect the result, and how are they handled?

---

## 4. Data Sources

All sources are free and public.

| Source | Use | URL |
|---|---|---|
| NVD CVE JSON 2.0 yearly feeds | Features: CVSS, CWE, CPE, description | `https://nvd.nist.gov/feeds/json/cve/2.0/` |
| CISA KEV | Labels | `https://www.cisa.gov/.../known_exploited_vulnerabilities.json` |
| EPSS | Baseline only | `https://epss.cyentia.com/epss_scores-YYYY-MM-DD.csv.gz` |

### Snapshot inventory (2026-11-30)

| Item | Count / value |
|---|---|
| NVD records parsed (2022–2026) | 243,025 |
| KEV entries | 1,808 |
| Dataset rows after cohort filtering | 236,913 |
| Earliest CVE | CVE-2022-22293, published 2022-01-02 |
| Latest CVE | 2026-11-29 |
| CVEs before 2022-01-01 | 0 (excluded by design) |
| EPSS archived snapshot | `epss_2026-05-04.csv.gz` |

Every download is pinned to a snapshot date and stored under
`data/raw/<snapshot>/`, so evaluation numbers remain re-derivable even though
the upstream feeds change daily.

---

## 5. Label Definition

The label answers a *dated* question:

```
positive  <=>  CVE added to KEV within 180 days of its NVD publication date
eligible  <=>  at least 180 + 30 days of follow-up at the snapshot date
cohort    <=>  published >= 2022-01-01 and status is not "Rejected"
```

### Why fixed horizon

Labelling by current KEV membership confounds exploitation with time. A CVE
published in 2022 has had years to be caught; one published last month has had
weeks. A model trained that way partly learns "old = risky" and collapses on new
CVEs. The fixed horizon removes that.

### Why the 30-day observation buffer

KEV `dateAdded` lags real exploitation. A CVE needs `180 + 30` days of follow-up
before it can be called a negative, because it might still be added tomorrow.

### Label counts by horizon

| Horizon | Rows all | Rows eligible | Positives (all) | Positives (eligible) | Positive rate (eligible) |
|---|---|---|---|---|---|
| 30 days | 236,913 | 204,466 | 589 | 537 | 0.263% |
| 90 days | 236,913 | 177,458 | 699 | 594 | 0.335% |
| 180 days (primary) | 236,913 | 153,412 | 766 | 589 | 0.384% |
| 365 days | 236,913 | 124,810 | 827 | 555 | 0.445% |

The 30-day row was computed for the planned EPSS-fair comparison; it is not yet
part of the default training pipeline.

### KEV reporting lag (measured)

Among labelled positives, days from NVD publication to KEV `dateAdded`:

| Statistic | Days |
|---|---|
| Median | 3 |
| 75th percentile | 26 |
| 90th percentile | 87 |

Share added within 30 / 90 / 180 days: **77% / 91% / 100%**.

This is the empirical justification for the 30-day buffer.

---

## 6. Cohort and Temporal Split

### Cohort rules

- Published on or after **2022-01-01** (KEV began Nov 2021; earlier exploitation
  is unobservable).
- Rejected CVEs removed.
- No deduplication by default (see Section 14.3).

### Split design

Pure chronological split with explicit embargo gaps:

```
train | 60-day embargo | val | 60-day embargo | test
```

| Window | Dates | Rows | Positives |
|---|---|---|---|
| Train | up to 2024-09-06 | 72,923 | 307 |
| Validation | 2024-11-05 to 2025-03-05 | 15,397 | 57 |
| Test | 2025-05-04 to 2026-05-04 | 51,279 | 168 |

Windows are anchored to the snapshot date:

```
test_end   = snapshot - (horizon + buffer)
test_start = test_end - 365 days
val_end    = test_start - 60 days
val_start  = val_end - 120 days
train_end  = val_start - 60 days
```

The test window is one full year so the 95% bootstrap intervals are usable; a
180-day test window left only about 88 positives.

### Why embargoes

Exploitation campaigns and batch advisories cluster in time. A gap prevents a
test CVE from sharing campaign context with a training CVE.

---

## 7. Feature Engineering

Features are built from information plausibly knowable at publication time.

| Group | Features |
|---|---|
| CVSS | Base score, attack vector, attack complexity, privileges required, user interaction, scope, confidentiality/integrity/availability impact |
| Weakness | CWE (top 100 categories) |
| Affected products | CPE count; vendor and product (top 300 each) |
| Description | TF-IDF, 8,000 features, `min_df=3` |
| Derived indicators | `cvss_missing`, description length (characters and words) |
| Keyword flags | RCE, deserialization, auth bypass, SQL injection, XSS, DoS, memory corruption, path traversal, SSRF, XXE, CSRF, file upload, privilege escalation, information disclosure |

### Explicitly excluded (leakage)

- Days since publication / CVE age.
- KEV membership or KEV dates.
- Reference count and any exploit-link / "Exploit" tag.
- Any feature derived from post-publication updates.

### Preprocessing discipline

- TF-IDF vocabulary and categorical encoders are fitted on **training data
  only**.
- The same fitted builder transforms validation and test rows.
- Empty transforms preserve the correct matrix width.

---

## 8. Model

**Algorithm:** LightGBM gradient-boosted decision trees, binary objective.

### Final hyperparameters

| Parameter | Value |
|---|---|
| Objective | `binary` |
| Metric (early stopping) | `auc` |
| Learning rate | 0.03 |
| Num leaves | 7 |
| Min data in leaf | 30 |
| Max bin | 127 |
| Feature fraction | 0.4 |
| L2 regularization | 5.0 |
| Scale pos weight | 1.0 (no class weighting) |
| Num threads | 3 |
| Max rounds | 1,500 |
| Early stopping | 100 rounds |
| Seed | 42 |

### Why small trees and no class weighting

The first configuration (31 leaves, `scale_pos_weight`, average-precision early
stopping) reached only **PR-AUC 0.043** with precision@100 of 0.12. A validation
sweep found that small trees, no class weighting, and AUC-based early stopping
performed substantially better. The winning configuration was also the best on
**validation**, so the choice does not depend on test results.

### Hyperparameter search summary

| Configuration | Best iter | Val PR-AUC | Test PR-AUC | Precision@100 |
|---|---|---|---|---|
| A: original (31 leaves, class weight) | 46 | 0.0573 | 0.0432 | 0.120 |
| B: small, no class weight | 399 | 0.1877 | 0.1031 | 0.180 |
| **C: tiny, no class weight (chosen)** | **173** | **0.2276** | **0.1070** | **0.260** |
| D: no vendor/product | 197 | 0.2007 | 0.1028 | 0.240 |
| Logistic regression | — | 0.0955 | 0.0795 | 0.200 |
| B + logistic ensemble | — | — | 0.1012 | 0.190 |
| C + logistic ensemble | — | — | 0.1026 | 0.190 |
| D + logistic ensemble | — | — | 0.1002 | 0.180 |

Ensembles did not improve on C. The no-vendor variant was slightly worse, so
vendor/product features are retained.

### Caveat: test numbers were observed during tuning

The tuning script printed test metrics for each configuration. Strictly, that
turns test into validation. The selection remains defensible because C also won
on validation (0.2276 vs next-best 0.2007), but future tuning should print
validation metrics only.

---

## 9. Calibration

Raw LightGBM scores are calibrated on the validation slice.

| Method | Test PR-AUC | Brier |
|---|---|---|
| **Platt / sigmoid (production)** | **0.1070** | **0.0031** |
| Isotonic | 0.0786 | 0.0032 |

Platt is used for production because it preserves ranking better here, is
monotonic, and does not overfit 57 validation positives the way isotonic can.

---

## 10. Explainability

Per-CVE explanations use LightGBM's native exact TreeSHAP
(`booster.predict(..., pred_contrib=True)`). The `shap` package is not required.

Each prediction returns the top five contributing features with:

- feature name and human-readable label,
- signed SHAP contribution,
- direction: "raises risk" or "lowers risk".

This is a genuine per-prediction attribution, not a global importance table
relabelled as an explanation.

A regression test reproduces the sparse-matrix SHAP path, because LightGBM
returns a sparse contribution matrix for sparse inputs.

---

## 11. Evaluation Methodology

### Primary metric: PR-AUC

Positives are under 1% of the cohort, so accuracy and ROC-AUC are misleading.
PR-AUC (average precision) is the headline.

### Secondary metrics

- Precision@k and recall@k, with **k capped at the number of test positives**
  (168) to avoid reporting precision over an impossible denominator.
- Bootstrap 95% confidence intervals (1,000 resamples) for PR-AUC and
  precision@k.
- Brier score and Expected Calibration Error for probability quality.
- ROC-AUC only as a footnote.

### Baselines

| Baseline | Purpose |
|---|---|
| Random scores | Floor |
| CVSS base score as ranker | "Is CVSS enough?" |
| CVSS >= 7 and CVSS >= 9 rules | Operational triage rules |
| Logistic regression + TF-IDF | Linear text baseline |
| EPSS at the test cutoff (2026-05-04) | Established exploitation predictor |

### Ablations and slices

- With/without reference and exploit-link features (leakage measurement).
- Without vendor/product features (vendor-fame reliance).
- Bias slices by vendor and CWE.
- Leave-one-vendor-out (only for vendors meeting positivity/row floors).

---

## 12. Results

### 12.1 Headline (test window)

| Metric | Value |
|---|---|
| Rows | 51,279 |
| Positives | 168 |
| Positive rate | 0.3276% |
| PR-AUC | 0.1070 |
| PR-AUC 95% CI | 0.0705–0.1554 |
| ROC-AUC | 0.9107 |
| Brier | 0.0031 |
| ECE | 0.0007 |

### 12.2 Model vs baselines

| Model | PR-AUC | ROC-AUC | Brier | ECE | n | Positives |
|---|---|---|---|---|---|---|
| **LightGBM + Platt** | **0.1070** | 0.9107 | 0.0031 | 0.0007 | 51,279 | 168 |
| EPSS at 2026-05-04 | **0.2570** | — | — | — | 51,277 | 168 |
| Logistic regression | 0.0795 | — | 0.0140 | — | 51,279 | 168 |
| CVSS score as ranker | 0.0143 | — | — | — | 51,279 | 168 |
| Random | 0.0037 | — | — | — | 51,279 | 168 |

CVSS threshold rules:

| Rule | Precision | Recall | F1 |
|---|---|---|---|
| CVSS >= 7 | 0.0064 | 0.8750 | 0.0126 |
| CVSS >= 9 | 0.0146 | 0.3988 | 0.0281 |

### 12.3 Precision and recall at k

| Cut | Precision | Recall | Effective k | Precision 95% CI |
|---|---|---|---|---|
| Top 50 | 0.320 | 0.0952 | 50 | 0.18–0.44 |
| Top 100 | 0.260 | 0.1548 | 100 | 0.17–0.34 |
| Top 250 | 0.1786 | 0.1786 | 168 (capped) | 0.119–0.238 |
| Top 5% | 0.0367 | 0.5595 | 2,564 | — |
| Top 10% | 0.0234 | 0.7143 | 5,128 | — |
| Top 20% | 0.0137 | 0.8333 | 10,256 | — |

At a 0.33% base rate, top-100 precision of 0.26 is a **78x lift**.

### 12.4 Calibration comparison

| Method | PR-AUC | Brier |
|---|---|---|
| Platt (production) | 0.1070 | 0.0031 |
| Isotonic | 0.0786 | 0.0032 |

### 12.5 Leakage ablation

| Experiment | n | Positives | PR-AUC | Precision@top 10% |
|---|---|---|---|---|
| Main (production) | 51,279 | 168 | 0.1070 | 0.0234 |
| With reference features (LEAK) | 51,279 | 168 | **0.1964** | 0.0250 |
| Without vendor/product | 51,279 | 168 | 0.0872 | 0.0217 |

Adding features that only exist after exploitation is known inflates PR-AUC by
about **84%** (0.107 to 0.196). This is the central leakage finding.

### 12.6 Bias slices (top by positives)

| Slice | Group | n | Positives | PR-AUC | Precision@top 10% |
|---|---|---|---|---|---|
| vendor | Microsoft | 1,285 | 29 | 0.0945 | 0.1016 |
| vendor | Google | 866 | 13 | 0.1188 | 0.0930 |
| vendor | Cisco | 222 | 12 | 0.3234 | 0.2727 |
| CWE | CWE-78 | 920 | 11 | 0.0663 | 0.0761 |
| CWE | CWE-502 | 668 | 11 | 0.3188 | 0.1061 |
| CWE | CWE-416 | 1,103 | 10 | 0.2283 | 0.0545 |
| vendor | Fortinet | 178 | 10 | 0.5115 | 0.3529 |
| CWE | CWE-94 | 640 | 9 | 0.4681 | 0.0938 |
| vendor | Apple | 631 | 7 | 0.6354 | 0.0794 |
| CWE | CWE-787 | 790 | 7 | 0.4506 | 0.0633 |
| CWE | CWE-20 | 881 | 7 | 0.2253 | 0.0682 |
| CWE | CWE-843 | 118 | 5 | 0.1198 | 0.1818 |

Performance is uneven across vendors: strong for Fortinet/Apple slices, weaker
for Microsoft/Google. KEV curation bias partially explains this.

### 12.7 Decision bands

Bands are chosen on validation, never on test.

| Band | Threshold | Meaning |
|---|---|---|
| Red | >= 0.0599 | High KEV probability — fix first |
| Amber | >= 0.0115 | Elevated KEV probability — monitor |
| Green | < 0.0115 | Low KEV probability — not a severity rating |

Method: **quantile fallback**, because the requested precision targets
(red 0.80, amber 0.50) were not attainable on validation. The bands therefore
represent capacity choices (roughly top 1% and top 5%) rather than guaranteed
precision. Achieved red-band test performance: precision 0.0798, recall 0.3333,
56 true positives, 646 false positives, 112 false negatives.

This is disclosed in the dashboard sidebar and in the results.

Bands describe **KEV probability, not severity**. A CVSS 9.8 CVE can legitimately
sit in the green band; the dashboard therefore shows CVSS severity separately
and flags the combination "high/critical severity + green band" for manual
review. Missing CPE, vendor, or CWE also lowers the displayed confidence label,
because those are strong model inputs and new CVEs are often not yet enriched.

---

## 13. Data Quality Findings

### 13.1 KEV reporting lag

Covered in Section 5. Median lag is 3 days, but the 90th percentile is 87 days,
which is why negatives require a 30-day buffer.

### 13.2 NVD enrichment backlog

| Window | Rows | CVSS missing | CPE missing |
|---|---|---|---|
| Last 7 days | 2,853 | 21.52% | 97.76% |
| Last 30 days | 15,575 | 15.15% | 85.20% |

Recent CVEs are much more likely to be unenriched. They are kept, given a
`cvss_missing` indicator, and flagged **provisional** rather than dropped. This
preserves the newest and most operationally relevant rows.

### 13.3 Near-duplicate audit

| Metric | Value |
|---|---|
| Rows | 236,913 |
| Duplicate rows | 11,910 |
| Duplicate groups | 4,857 |
| Rows in duplicate groups | 16,767 |
| **Positives in duplicate rows** | **60** |
| Groups with identical CPE | 4,437 |
| Groups published same day | 3,400 |

Deduplication is **disabled**. Collapsing identical (description, vendor,
product) groups would delete 60 of 766 positives, and many groups are distinct
CVEs published in a single batch advisory (for example, nine Aruba ClearPass
CVEs sharing one text). The audit is published instead.

---

## 14. Known Limitations

1. **KEV reporting lag.** `dateAdded` is a cataloguing date, not the first
   exploitation date. Labels are a conservative lower bound.
2. **KEV curation bias.** KEV over-represents popular vendors and high-profile
   bugs. The model inherits part of this; bias slices and the no-vendor ablation
   quantify it.
3. **NVD enrichment backlog.** Recent CVEs often lack CVSS/CPE; they are scored
   provisionally.
4. **Does not beat EPSS.** EPSS scores 0.257 on the same rows versus 0.107 here.
   No superiority claim is made.
5. **Prediction window.** Scores are only meaningful within 180 days of
   publication. Outside that window the system refuses a confident verdict.
6. **Static assessment.** A score reflects publication-time information and is
   not re-scored as new exploitation evidence arrives.
7. **Retrospective NVD features.** Public NVD feeds are not point-in-time
   snapshots. Fields such as CVSS, CWE, and references may have been enriched
   after a CVE's publication date. This is a residual leakage risk that cannot
   be fully removed without historical NVD snapshots; it is documented rather
   than hidden.
8. **Leave-one-vendor-out not estimable.** No vendor met the floors of 30
   positives and 500 rows, so the LOVO table is empty. This is reported, not
   fabricated.
9. **Test-set observation during tuning.** The tuning probe printed test metrics
   alongside validation metrics. Config C also won on validation, so the choice
   is defensible, but the observation is disclosed.
10. **Small positive counts.** 168 test positives produce wide confidence
    intervals. Point estimates should not be over-interpreted.
11. **Near-duplicates retained.** See Section 13.3.
12. **Live outcomes are pending.** The bootstrap feed has 1 known positive and
    3,886 pending. No prospective PR-AUC is claimed until the 180 + 30 day
    windows mature; the report prints "not yet estimable" instead of a number.

---

## 15. System Architecture

```
NVD yearly feeds --+
CISA KEV ----------+--> stream-parse (ijson) --> fixed-horizon labels --> audit
EPSS archive ------+                                        |
                                                            v
                         temporal split: train | embargo | val | embargo | test
                                                            |
                                                            v
              features (CVSS vector, CWE, CPE vendor/product, TF-IDF,
              exploit-keyword flags, cvss_missing) --> LightGBM
                                                            |
                         Platt calibration --> decision bands --> TreeSHAP
                                                            |
                 +------------------------------------------+-------------------+
                 v                                          v                   v
          reports/ (CSV, PNG)                     FastAPI /score       Streamlit dashboard
```

### Shared inference path

`src/predict.py::Scorer` is the single inference entry point used by the
dashboard, API, CLI scripts, and the scheduled job. This prevents scoring
disagreements between interfaces.

---

## 16. Repository Layout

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
  cveorg.py        CVE JSON 5.0 parsing, CVE.org lookup, delta.json discovery
  live.py          incremental windows, EPSS capture, ledger, KEV reconciliation
scripts/
  build_dataset.py fetch + parse + label -> data/processed/cve_dataset.parquet
  train_model.py   train + evaluate + persist models/ and reports/
  update_cves.py   scheduled job: ingest -> score -> reconcile -> report
  reconcile_prospective.py  KEV outcomes only
  report_prospective.py     rebuild reports/prospective.{json,md}
  register_task.ps1         Windows Task Scheduler registration
  run_update.ps1            logging wrapper used by the Windows task
  tune_quick.py    validation sweep for model configurations
  write_results.py render reports into RESULTS.md and README
  score_cve.py     CLI for a single CVE
  example_cves.py  curated demonstration IDs
api/main.py        FastAPI service
app/Home.py        Streamlit dashboard
data/scores/       predictions.jsonl, cve_scores.jsonl, reconciled.jsonl,
                   revisions.jsonl
data/live/         state.json + re-downloadable caches
tests/             40 tests
models/            trained model, calibrators, feature builder, metadata
reports/           metrics, ablations, plots, manifest, prospective report
docs/              PROJECT_DOCUMENTATION.{md,html,pdf}, LIVE_PIPELINE.md
Dockerfile, packages.txt, .dockerignore, .streamlit/config.toml
.github/workflows/update_cves.yml
run_dashboard.ps1, run_api.ps1
```

---

## 17. API Reference

Run:

```powershell
.\run_api.ps1
```

Base URL: `http://127.0.0.1:8000`

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Status, snapshot, model version, test PR-AUC, live feed count |
| GET | `/bands` | Decision thresholds and method |
| POST | `/score` | Score one record or a list of records |
| GET | `/cve/{cve_id}` | Look up locally, then NVD, then CVE.org, and score it |
| GET | `/latest` | Live feed; filters `limit`, `band`, `since`, `q`; `sort=recent|risk` |
| GET | `/prospective` | Matured/pending counts and model-vs-EPSS metrics |
| GET | `/pipeline/status` | Last successful state and the last run-log entry |
| GET | `/sources` | Ingestion sources and their roles |
| GET | `/ranked` | Rank the most recent local CVEs (offline demo mode) |

Example:

```powershell
Invoke-RestMethod http://localhost:8000/cve/CVE-2024-3400
Invoke-RestMethod "http://localhost:8000/latest?band=red,amber&sort=risk&limit=20"
```

Response fields: `cve_id`, `probability`, `band`, `in_window`,
`days_since_publish`, `provisional`, `verdict`, `reasons` (top TreeSHAP
contributions), plus live-ledger fields `model_version`, `epss`, `epss_date`,
`first_probability`, `origin`, and `reconciled`.

---

## 18. Dashboard Guide

Run:

```powershell
.\run_dashboard.ps1
```

URL: `http://localhost:8501`

| Tab | Purpose |
|---|---|
| **Search CVE** | Score one CVE by ID; shows probability, band, verdict, TreeSHAP reason table, and the record used. |
| **Rank a list** | Upload a CSV with a `cve_id` column or paste IDs; returns a ranked table. |
| **Live feed** | Reads `data/scores/cve_scores.jsonl`; band counts, band/CVE/vendor filters, minimum-probability slider, risk/recent sort, CSV download, EPSS column, pipeline health, and the prospective outcome summary. |
| **Analytics** | Test metrics, baseline table, calibration, leakage ablation, LOVO, PR curve, reliability diagram, bias slices. |
| **About** | Plain-language statement of what the model does and does not do. |

Sidebar shows snapshot, PR-AUC, feature count, and decision bands. If the model
file is missing, the app falls back to a dataset overview instead of crashing.

---

## 19. Live Pipeline: Ingestion, Ledger, Reconciliation

The model is frozen. The live system is an **operational wrapper** that turns new
public data into a scored, auditable feed and later checks whether the
predictions were right.

### 19.1 Sources and roles

| Source | Role | Failure behaviour |
|---|---|---|
| NVD CVE API 2.0 | Primary; publication window (plus optional lastModified window) | Retries with exponential backoff on 403/429/5xx; falls back to the recent feed |
| NVD recent bulk feed | Fallback; all CVEs modified in the last 8 days | Cached for 1 hour, then filtered to the requested window |
| CVE.org delta manifest + CVE Services | Early discovery via the public `delta.json`; lookup fallback for CVEs NVD has not published/enriched | Delta records are marked `source="cve.org_delta"`; lookup records `source="cve.org"` |
| CISA KEV | Outcomes for reconciliation | Cached for 6 hours |
| EPSS current CSV | Captured at prediction time for a fair baseline | Prediction is still stored with `epss=null` if unavailable |

### 19.2 Flow

```
state.json (last successful pub_end)
        │
        ▼
publication window = [last_pub_end - 6h, now]  (lookback on first run)
        │
        ├─ NVD API (paginated, 120-day chunks) ──► fallback: NVD recent feed
        │
        └─ CVE.org delta.json (new IDs not in NVD/ledger) ──► CNA record
        ▼
normalise (drop Rejected/no published, dedupe by CVE, keep richest copy)
        │
        ▼
EPSS join (same run) ─► frozen LightGBM + Platt ─► bands/verdict
        │
        ├─ predictions.jsonl   first score per (cve_id, model_version), append-only
        ├─ cve_scores.jsonl    latest view, safe to rewrite
        └─ revisions.jsonl     audit log for provisional -> enriched re-scores
        │
        ▼
KEV reconciliation ─► reconciled.jsonl ─► reports/prospective.{json,md}
        │
        ▼
state.json (written only after a successful run)
```

### 19.3 Prospective integrity

The first prediction per `(cve_id, model_version)` is immutable. A later NVD
enrichment may change the *latest* view, but it cannot change the stored first
probability. `revisions.jsonl` records the old/new probability and input hashes.
The prospective report always uses the first probability. The `origin` field is:

- `live` — first scored within 7 days of publication;
- `late` — first scored after 7 days (for example, a late NVD publication);
- `backfill` — one-off historical seed, explicitly excluded from "live" claims.

### 19.4 Reconciliation

For each prediction, with horizon `h = 180` days and KEV buffer `b = 30` days:

- **positive** if `KEV.dateAdded` is within `[published, published + h]`;
- **negative** only if `today >= published + h + b` and no such KEV entry exists;
- **pending** otherwise.

Pending rows are never treated as negatives. A live feed started today has no
180-day outcomes until next year; the report says so instead of printing a fake
metric. The bootstrap run on 2026-12-01 scored 3,887 CVEs: 1 was already a
positive (KEV within 180 days), 13 were amber, 0 red, and 3,886 remain pending.
One row came from CVE.org's delta feed on publication day, before NVD enrichment.

### 19.5 Schedules

Both schedulers run the same CLI.

| Scheduler | File | Cadence |
|---|---|---|
| GitHub Actions | `.github/workflows/update_cves.yml` | every 6 hours (`0 */6 * * *`) plus manual dispatch |
| Windows Task Scheduler | `scripts/register_task.ps1` → `run_update.ps1` | configurable, default 6 hours |

GitHub Actions commits the ledgers, `data/live/state.json`, the run log, and the
prospective report. It needs `permissions: contents: write` and, optionally, an
`NVD_API_KEY` repository secret (strongly recommended: 50 instead of 5 requests
per 30 seconds).

### 19.6 Commands

```powershell
# one cycle (what the schedulers run)
python scripts/update_cves.py

# first run / manual catch-up
python scripts/update_cves.py --lookback-days 14

# historical backfill (marked backfill; does not advance the live cursor)
python scripts/update_cves.py --backfill-days 120

# reconcile/report without fetching
python scripts/reconcile_prospective.py
python scripts/report_prospective.py

# local Windows scheduler
powershell -ExecutionPolicy Bypass -File scripts/register_task.ps1 -RunNow
```

Useful flags: `--no-epss`, `--no-reconcile`, `--no-refresh`, `--max-records`,
`--max-refresh`, `--dry-run`.

### 19.7 Failure handling

- **NVD API 403/429/5xx:** exponential backoff, then recent-feed fallback.
- **Both NVD paths fail:** the run exits non-zero, writes `ok=false` to the run
  log, and does **not** advance `state.json`. The next run retries the window.
- **EPSS/KEV unavailable:** the run continues; EPSS is stored as `null` or
  reconciliation is skipped, and the next run fills it in.
- **Empty window:** no ledger write, but state and a run record are still written.

### 19.8 What the live pipeline does not do

- It does not retrain. Drift requires a deliberate retrain with a new snapshot
  and a new model version.
- It does not claim real-time. The cadence is six hours.
- It does not treat "not yet mature" as negative.
- It does not update the first prediction with hindsight.

A standalone operations guide is in [`docs/LIVE_PIPELINE.md`](LIVE_PIPELINE.md).

---

## 20. Reproducibility

- Every download is content-addressed by snapshot date under `data/raw/`.
- `reports/dataset_manifest.json` records NVD/KEV counts, dedupe audit, label
  counts per horizon, and enrichment backlog.
- `models/model_meta.json` records the exact split windows, feature list, and
  test metrics used by the dashboard and API.
- `reports/RESULTS.md` is generated by `scripts/write_results.py`.
- Seeds: `SEED = 42` for model and bootstrap sampling.

### Quickstart

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe scripts\build_dataset.py
.\.venv\Scripts\python.exe scripts\train_model.py
.\run_dashboard.ps1
.\run_api.ps1
```

Pin a snapshot with `$env:SNAPSHOT_DATE="2026-11-30"`.

---

## 21. Testing

```powershell
.\.venv\Scripts\python.exe -m pytest tests -q
```

**40 tests pass.** Coverage includes:

- horizon math and label correctness,
- cohort and Rejected filtering,
- observation buffer eligibility,
- KEV-before-publication clamp,
- absence of leaky columns in the feature matrix,
- `cvss_missing` indicator,
- dedupe behaviour,
- capped precision@k,
- ECE bounds,
- bootstrap ordering,
- threshold selection,
- sparse-matrix TreeSHAP regression,
- incremental-window overlap and 120-day clamping,
- first-prediction immutability and latest-view preservation,
- EPSS CSV parsing and case-insensitive join,
- CVE.org JSON 5.0 parsing (CVSS v3.1 and v4),
- CVE.org delta filtering (new IDs only, deduplicated),
- mixed NVD/CVE.org timestamp parsing,
- KEV positive/negative/pending reconciliation,
- the same-day-publication window regression.

---

## 22. Hardware and Performance

Target machine: Ryzen 3 3300U, 4 cores / 4 threads, about 5.9 GB usable RAM,
no CUDA, about 30 GB free disk.

| Operation | Approximate time | Peak memory |
|---|---|---|
| Dataset build (parse 243k NVD records) | 10–30 min | ~1 GB |
| Model training (main fit, early stopping) | 3–5 min | ~1.1 GB |
| Full evaluation incl. ablations | 10–20 min | ~1.1 GB |
| Dashboard idle | — | ~550 MB |

Design choices driven by the hardware:

- NVD feeds are stream-parsed with `ijson`; a full feed is never materialised as
  Python objects.
- TF-IDF is capped at **8,000** features and kept sparse.
- LightGBM uses `num_threads=3`, `max_bin=127`, small trees, and early stopping.
- SHAP comes from LightGBM's native `pred_contrib=True`; no extra dependency and
  no GPU.

---

## 23. Deployment

| Component | Status |
|---|---|
| Local virtual environment | Complete |
| PowerShell launch scripts | Complete (`run_dashboard.ps1`, `run_api.ps1`) |
| Dockerfile for API | Complete (`python:3.11-slim` + `libgomp1`, `${PORT:-8000}`) |
| `.dockerignore` / `packages.txt` / Streamlit config | Complete |
| Local git repository | Complete; root commit created |
| GitHub repository | **Not created remotely** |
| Streamlit Community Cloud | **Not deployed** |
| API container host (Render/Fly/Cloud Run) | **Not deployed** |
| Scheduled job (GitHub Actions) | Workflow complete; runs once the repo is on GitHub |
| Scheduled job (Windows Task Scheduler) | Script complete; registers with `register_task.ps1` |
| Prospective ledger + reconciliation | Complete; outcomes mature over time |

Deployment plan:

1. The local repository is initialized with a root commit. Create a GitHub
   repository and push it; `models/`, the processed parquet, and `data/scores/`
   are already tracked (the ledgers are the deployed feed). `.venv/` and
   `data/raw/` are ignored.
2. Deploy the dashboard to Streamlit Community Cloud with entry point
   `app/Home.py`, Python 3.11, and an `NVD_API_KEY` secret. `packages.txt`
   supplies `libgomp1`; `models/` and the parquet make Rank/overview work.
3. Add `NVD_API_KEY` as a GitHub Actions secret, then run the workflow manually
   once to verify it commits `data/scores/`, `data/live/state.json`, and the
   prospective report.
4. Deploy the API container to a CPU host. 512 MB is enough for `/score` and
   `/cve`; `/ranked` loads the full parquet and may need 1 GB.
5. Optionally register the Windows task for a local scheduler.

Operational notes:

- GitHub pauses scheduled workflows after 60 days of repository inactivity.
- `data/scores/` grows over time; at roughly 1–2k new CVEs/week it is still small
  (tens of MB per year), but it should be monitored.
- The processed parquet is 49 MB. GitHub warns above 50 MB per file; if a future
  snapshot crosses that line, move it to Git LFS or a release asset and point
  the dashboard loader at it.
- The API and dashboard are read-only consumers of the ledgers; they never
  mutate predictions.

---

## 24. Roadmap

Ordered by expected value per unit of effort.

| Priority | Improvement | Rationale |
|---|---|---|
| 1 | **30-day future holdout + EPSS comparison** | At 30 days, CVEs up to about 2026-10-01 are eligible, giving a holdout newer than the 180-day test can reach. It also matches EPSS's 30-day target. |
| 2 | **Model + EPSS ensemble** | The only credible path to "adds value over EPSS". Test whether the combination beats EPSS alone. |
| 3 | **Rolling-origin evaluation** | Three expanding folds provide stronger temporal evidence than one split; tune on validation only. |
| 4 | **Deployment** | Scheduler, local pipeline, ledgers, and Windows/GitHub automation are done; hosting the dashboard and API is the remaining step. |
| 5 | **Prospective ledger reconciliation** | **Implemented.** Predictions are timestamped; outcomes are reconciled as they mature. The report stays "not yet estimable" until then. |
| 6 | **Historical NVD snapshots** | Would remove the retrospective-feature leakage risk, but public point-in-time feeds are not readily available. |

Completed since the first version: the live ingestion/ledger/reconciliation loop,
EPSS-at-prediction capture, CVE.org delta discovery and lookup fallback, the GitHub Actions and Windows
schedulers, and the prospective report. The remaining high-value work is the
30-day future holdout, the EPSS ensemble test, and cloud hosting.

What will not help: more LightGBM tuning, more features without leakage
controls, or chasing a higher PR-AUC in isolation while EPSS remains at 0.257.

---

## 25. Interview Defense

### Q: EPSS already predicts exploitation. Why use your model?

**Standalone, you should not.** EPSS has a higher PR-AUC on the same rows
(0.257 vs 0.107). The defensible value is:

1. **Explanation.** EPSS is a score with no per-CVE reasons; this model returns
   TreeSHAP contributions.
2. **Day-0 scoring.** New CVEs can score immediately from NVD fields, with a
   provisional flag when enrichment is incomplete.
3. **Inspectable context.** Vendor/product/CWE features can be audited or
   tailored to an asset inventory.
4. **Ensemble potential.** Whether model + EPSS beats EPSS alone is untested and
   is the next experiment.

### Q: Isn't this just CVSS with extra steps?

No. CVSS as a ranker scores 0.0143; this model scores 0.1070. The CVSS >= 9 rule
has 0.0146 precision. The model learns from text, weakness type, and affected
products, not just severity.

### Q: How do you know you didn't leak the answer?

Three controls: (1) KEV-derived features are excluded, (2) reference and
exploit-link features are excluded from production, and (3) a with/without
ablation shows that admitting them inflates PR-AUC from 0.107 to 0.196. Tests
fail if leaky columns reappear.

### Q: Why not a random train/test split?

Random splitting lets the model train on 2025 CVEs and test on 2021 CVEs. The
real task is forward prediction. The split is chronological with 60-day
embargoes.

### Q: Why 180 days?

It matches the operational patching window and yields enough positives for
stable intervals. Sensitivity labels at 30, 90, and 365 days are computed. The
30-day horizon is the fairest comparison to EPSS.

### Q: Why keep near-duplicate CVEs?

Collapsing them would delete 60 of 766 positives, and many are distinct CVEs from
batch advisories. The audit is published instead of silently removing real
vulnerabilities.

### Q: What is the biggest weakness?

The model does not beat EPSS, and public NVD feeds are not point-in-time
snapshots, so some features may include post-publication enrichment. Both are
documented rather than hidden.

---

## 26. Glossary

| Term | Meaning |
|---|---|
| **CVE** | Common Vulnerabilities and Exposures identifier. |
| **NVD** | National Vulnerability Database; publishes CVSS, CWE, CPE, descriptions. |
| **KEV** | CISA's Known Exploited Vulnerabilities catalog. |
| **EPSS** | Exploit Prediction Scoring System; a daily probability of exploitation. |
| **CVSS** | Severity score for a vulnerability. |
| **CWE** | Weakness type classification. |
| **CPE** | Structured identifier for affected products. |
| **PR-AUC** | Area under the precision-recall curve (average precision). |
| **Brier score** | Mean squared error of predicted probabilities. |
| **ECE** | Expected Calibration Error. |
| **TreeSHAP** | Exact SHAP attributions for tree ensembles. |
| **Embargo** | A time gap between data splits to prevent campaign overlap. |
| **Left-truncation** | Missing history before a data source began. |
| **Right-censoring** | An outcome not yet observable because time has not passed. |

---

## 27. Appendix A: Configuration Constants

| Constant | Value |
|---|---|
| `SEED` | 42 |
| `COHORT_START` | 2022-01-01 |
| `HORIZON_DAYS` | 180 |
| `SENSITIVITY_HORIZONS` | 90, 365 |
| `OBSERVATION_BUFFER_DAYS` | 30 |
| `EMBARGO_DAYS` | 60 |
| `TEST_WINDOW_DAYS` | 365 |
| `VAL_WINDOW_DAYS` | 120 |
| `PREDICTION_WINDOW_DAYS` | 180 |
| `VENDOR_TOP_N` / `PRODUCT_TOP_N` | 300 / 300 |
| `CWE_TOP_N` | 100 |
| `TFIDF_MAX_FEATURES` | 8,000 |
| `TFIDF_MIN_DF` | 3 |
| `LGBM_ROUNDS` | 1,500 |
| `LGBM_EARLY_STOP` | 100 |
| `BOOTSTRAP_ROUNDS` | 1,000 |
| `LOVO_MIN_POSITIVES` / `LOVO_MIN_ROWS` | 30 / 500 |
| `ENABLE_DEDUPE` | False |
| `BAND_TARGETS` | red 0.80, amber 0.50 (not attainable; quantile fallback) |
| `LIVE_LOOKBACK_DAYS` | 7 |
| `LIVE_REFRESH_DAYS` | 2 |
| `LIVE_MAX_LOOKBACK_DAYS` | 120 (NVD per-query limit) |
| `LIVE_MAX_RECORDS` | 5,000 per run (safety cap) |
| `LIVE_CVEORG_MAX` | 100 early CVE.org records per run |
| `LIVE_CVEORG_CACHE_MINUTES` | 15 |
| `LIVE_FIRST_SEEN_DAYS` | 7 (defines `origin="live"`) |

---

## 28. Appendix B: Artifact Inventory

| Path | Contents |
|---|---|
| `models/lightgbm.txt` | Trained LightGBM booster |
| `models/calibrators.joblib` | Platt and isotonic calibrators |
| `models/feature_builder.joblib` | Fitted TF-IDF and categorical encoders |
| `models/decision_bands.json` | Red/amber thresholds and method |
| `models/model_meta.json` | Snapshot, windows, feature list, metrics |
| `reports/RESULTS.md` | Rendered results document |
| `reports/eval_table.csv` | Model vs baseline comparison |
| `reports/leakage_ablation.csv` | Leakage and no-vendor ablations |
| `reports/calibration_comparison.csv` | Platt vs isotonic |
| `reports/bias_slices.csv` | Vendor and CWE slices |
| `reports/lovo.csv` | Empty (not estimable) |
| `reports/dataset_manifest.json` | Data inventory and label counts |
| `reports/dedup_audit.json` | Near-duplicate audit |
| `reports/label_definition.md` | Label definition write-up |
| `reports/pr_curve.png` | Precision-recall curve |
| `reports/calibration.png` | Reliability diagram |
| `reports/pipeline_runs.jsonl` | One record per live-pipeline run, including failures |
| `reports/prospective.json` / `.md` | Matured/pending outcomes and model-vs-EPSS metrics |
| `data/processed/cve_dataset.parquet` | Processed dataset |
| `data/scores/predictions.jsonl` | Append-only first prediction per CVE/model version |
| `data/scores/cve_scores.jsonl` | Latest live view for dashboard/API |
| `data/scores/reconciled.jsonl` | KEV outcome per prediction |
| `data/scores/revisions.jsonl` | Audit log of provisional → enriched re-scores |
| `data/live/state.json` | Incremental cursor and last run status |
| `docs/LIVE_PIPELINE.md` | Live-pipeline operations guide |

---

## 29. Appendix C: Documentation Changelog

| Date | Change |
|---|---|
| 2026-11-30 | Dataset built; first model trained; dashboard and API verified. |
| 2026-11-30 | Model retuned (config C); PR-AUC 0.0432 to 0.1070; reports regenerated. |
| 2026-12-01 | Automated tests expanded to 20, including sparse-SHAP regression. |
| 2026-12-02 | Full project documentation compiled and exported to PDF. |
| 2026-12-02 | Live pipeline added: NVD API + recent-feed fallback, CVE.org delta discovery + lookup, EPSS-at-prediction, append-only ledger, KEV reconciliation, prospective report, GitHub Actions and Windows schedulers. Tests expanded to 40. Bootstrap feed: 3,887 CVEs (2026-11-24 → 2026-12-01). |

---

*End of document.*
