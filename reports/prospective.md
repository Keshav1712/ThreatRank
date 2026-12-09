# Prospective outcome report

As of **2026-12-09** · horizon **180 days** · KEV buffer **30 days**

Predictions in ledger: **11,951** · matured: **9** · pending: **11,942**

## Status

| status | rows |
|---|---:|
| positive | 9 |
| negative | 0 |
| pending | 11,942 |
| unknown | 0 |

Next maturity: **2027-06-22** · last pending maturity: **2027-07-07**

## Matured outcomes

| group | n | positives | prevalence | PR-AUC | 95% CI | Brier | P@10 | R@10 |
|---|---:|---:|---:|---:|---|---:|---:|---:|
| all | 9 | 9 | 1.0000 | — | — | — | — | — |
| live | 9 | 9 | 1.0000 | — | — | — | — | — |

### Model vs EPSS — all (paired rows, n=3)

| ranker | PR-AUC | Brier | P@10 |
|---|---:|---:|---:|
| LightGBM | — | — | — |
| EPSS at prediction | — | — | — |

### Model vs EPSS — live (paired rows, n=3)

| ranker | PR-AUC | Brier | P@10 |
|---|---:|---:|---:|
| LightGBM | — | — | — |
| EPSS at prediction | — | — | — |

## Notes

Only rows whose 180-day horizon plus the 30-day KEV reporting buffer has passed are counted as negatives.  Pending rows are not silently treated as negatives.  'live' rows were first scored within 7 days of publication; 'backfill'/'late' rows are reported separately.
