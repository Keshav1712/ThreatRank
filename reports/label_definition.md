# Label definition

**Question the model answers:** will this CVE be added to CISA KEV within
**180 days** of its NVD publication date?

## Why not "is it in KEV today"

Labeling by current KEV membership confounds exploitation with time: a CVE
published in 2022 has had years to be caught, a CVE published last month has
had weeks. A model trained that way partly learns "old = risky" and collapses
on new CVEs. We use a fixed horizon instead, so every CVE is judged over the
same window.

## Cohort

* Start: **2022-01-01** (KEV only exists from Nov 2021, so
  earlier exploitation is unobservable - left-truncation).
* Eligibility: a CVE needs **180 + 30**
  days of follow-up before it can be called a negative. The extra
  30 days buffer for KEV's own reporting lag.
* Rejected CVEs are removed.

## Known limitations

1. **KEV reporting lag.** `dateAdded` reflects when CISA catalogued a CVE, not
   when it was first exploited, so labels are a conservative lower bound.
2. **KEV curation bias.** KEV skews toward popular vendors and high-profile
   bugs; per-vendor slices and a no-vendor ablation are reported to quantify
   how much the model leans on vendor fame.
3. **NVD enrichment delay.** Recent CVEs may lack CVSS/CPE; they are scored
   with a `cvss_missing` indicator and flagged provisional rather than dropped.

## Snapshot

* Snapshot date: **2026-11-30**
* NVD records parsed: **243,025**
* KEV entries: **1,808**
* Dataset rows: **236,913**
* Near-duplicate audit: **11,910** rows in
  **4,857** identical
  (description, vendor, product) groups. Collapsing is **disabled** because
  those groups contain **60**
  positives and many are distinct CVEs from batch advisories.

## Label counts by horizon

```json
{
  "90": {
    "rows_all": 236913,
    "rows_eligible": 177458,
    "positives_all": 699,
    "positives_eligible": 594,
    "positive_rate_eligible": 0.00335
  },
  "180": {
    "rows_all": 236913,
    "rows_eligible": 153412,
    "positives_all": 766,
    "positives_eligible": 589,
    "positive_rate_eligible": 0.00384
  },
  "365": {
    "rows_all": 236913,
    "rows_eligible": 124810,
    "positives_all": 827,
    "positives_eligible": 555,
    "positive_rate_eligible": 0.00445
  }
}
```
