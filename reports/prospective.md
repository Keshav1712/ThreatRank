# Prospective outcome report

As of **2026-12-10** · horizon **180 days** · KEV buffer **30 days**

Predictions in ledger: **12,669** · matured: **10** · pending: **12,659**

## Status

| status | rows |
|---|---:|
| positive | 10 |
| negative | 0 |
| pending | 12,659 |
| unknown | 0 |

Next maturity: **2027-06-22** · last pending maturity: **2027-07-08**

## Matured outcomes

| group | n | positives | prevalence | PR-AUC | 95% CI | Brier | P@10 | R@10 |
|---|---:|---:|---:|---:|---|---:|---:|---:|
| all | 10 | 10 | 1.0000 | — | — | — | — | — |
| live | 10 | 10 | 1.0000 | — | — | — | — | — |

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
