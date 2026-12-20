# Prospective outcome report

As of **2026-12-20** · horizon **180 days** · KEV buffer **30 days**

Predictions in ledger: **18,417** · matured: **31** · pending: **18,386**

## Status

| status | rows |
|---|---:|
| positive | 31 |
| negative | 0 |
| pending | 18,386 |
| unknown | 0 |

Next maturity: **2027-06-22** · last pending maturity: **2027-07-18**

## Matured outcomes

| group | n | positives | prevalence | PR-AUC | 95% CI | Brier | P@10 | R@10 |
|---|---:|---:|---:|---:|---|---:|---:|---:|
| all | 31 | 31 | 1.0000 | — | — | — | — | — |
| live | 31 | 31 | 1.0000 | — | — | — | — | — |

### Model vs EPSS — all (paired rows, n=5)

| ranker | PR-AUC | Brier | P@10 |
|---|---:|---:|---:|
| LightGBM | — | — | — |
| EPSS at prediction | — | — | — |

### Model vs EPSS — live (paired rows, n=5)

| ranker | PR-AUC | Brier | P@10 |
|---|---:|---:|---:|
| LightGBM | — | — | — |
| EPSS at prediction | — | — | — |

## Notes

Only rows whose 180-day horizon plus the 30-day KEV reporting buffer has passed are counted as negatives.  Pending rows are not silently treated as negatives.  'live' rows were first scored within 7 days of publication; 'backfill'/'late' rows are reported separately.
