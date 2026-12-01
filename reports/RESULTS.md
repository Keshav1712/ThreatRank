# Results

Snapshot **2026-11-30** · label horizon **180 days** · test window **2025-05-04 → 2026-05-04**.

## Headline

- Test rows: **51,279**
- Test positives: **168** (0.33%)
- **PR-AUC: 0.1070** (95% CI 0.0705–0.1554)
- Brier: 0.0031 · ECE: 0.0007
- ROC-AUC (footnote only): 0.9107
- Decision bands: red ≥ 0.060, amber ≥ 0.012 (quantile fallback)

## Model vs baselines

| model | pr_auc | roc_auc | brier | ece | n | positives | precision | recall | f1 | coverage |
|---|---|---|---|---|---|---|---|---|---|---|
| lightgbm_platt | 0.1070 | 0.9107 | 0.0031 | 0.0007 | 51279 | 168 |  |  |  |  |
| cvss_score_as_ranker | 0.0143 |  |  |  | 51279 | 168 |  |  |  |  |
| cvss>=7 |  |  |  |  | 51279 | 168 | 0.0064 | 0.8750 | 0.0126 |  |
| cvss>=9 |  |  |  |  | 51279 | 168 | 0.0146 | 0.3988 | 0.0281 |  |
| random | 0.0037 |  |  |  | 51279 | 168 |  |  |  |  |
| logistic_regression | 0.0795 |  | 0.0140 |  | 51279 | 168 |  |  |  |  |
| epss_at_2026-05-04 | 0.2570 |  |  |  | 51277 | 168 |  |  |  | 1.0000 |

## Calibration

| method | pr_auc | brier |
|---|---|---|
| platt | 0.1070 | 0.0031 |
| isotonic | 0.0786 | 0.0032 |

## Finding 1 - leakage ablation

Adding reference-count / exploit-link features (which only exist *after* exploitation is known) inflates test PR-AUC:

| experiment | n | positives | pr_auc | precision_top10pct |
|---|---|---|---|---|
| main | 51279 | 168 | 0.1070 | 0.0234 |
| with_reference_features(LEAK) | 51279 | 168 | 0.1964 | 0.0250 |
| no_vendor_features | 51279 | 168 | 0.0872 | 0.0217 |

## Bias slices (top by positives)

| slice | group | n | positives | pr_auc | precision_top10pct |
|---|---|---|---|---|---|
| vendor | microsoft | 1285 | 29 | 0.0945 | 0.1016 |
| vendor | google | 866 | 13 | 0.1188 | 0.0930 |
| vendor | cisco | 222 | 12 | 0.3234 | 0.2727 |
| cwe | CWE-78 | 920 | 11 | 0.0663 | 0.0761 |
| cwe | CWE-502 | 668 | 11 | 0.3188 | 0.1061 |
| cwe | CWE-416 | 1103 | 10 | 0.2283 | 0.0545 |
| vendor | fortinet | 178 | 10 | 0.5115 | 0.3529 |
| cwe | CWE-94 | 640 | 9 | 0.4681 | 0.0938 |
| vendor | apple | 631 | 7 | 0.6354 | 0.0794 |
| cwe | CWE-787 | 790 | 7 | 0.4506 | 0.0633 |
| cwe | CWE-20 | 881 | 7 | 0.2253 | 0.0682 |
| cwe | CWE-843 | 118 | 5 | 0.1198 | 0.1818 |

## Finding 3 - KEV reporting lag

Among labelled positives, days from NVD publication to KEV `dateAdded`: median **3**, p75 **26**, p90 **87**.
Share added within 30/90/180 days: **77% / 91% / 100%**.

This is why a CVE needs a 30-day observation buffer before it can be called a negative.

## Finding 2 - NVD enrichment backlog

| window | rows | cvss_missing_pct | cpe_missing_pct |
|---|---|---|---|
| last_7d | 2853 | 21.52 | 97.76 |
| last_30d | 15575 | 15.15 | 85.20 |

Recent CVEs are much more likely to be missing CVSS and CPE data. The model keeps them (`cvss_missing` indicator, provisional flag) rather than dropping the newest, most operationally relevant rows.
