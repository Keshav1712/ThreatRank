# ThreatRank live CVE pipeline — operations guide

This document describes the part of the project that runs **after** the model is
trained: how new CVEs are acquired, scored, stored, scheduled, and reconciled
against CISA KEV.

The model is frozen. The live pipeline never retrains; it only scores and
records. Retraining is a separate, deliberate action with a new snapshot and a
new model version.

---

## 1. Why a ledger instead of a single JSON file

A naive "score the last 7 days and overwrite the feed" job has two fatal flaws:

1. **Hindsight.** If a CVE is re-scored after NVD adds CVSS or after it appears
   in KEV, the stored probability is no longer the prediction that was made at
   publication time. Any later evaluation is then optimistic.
2. **No denominators.** Without a stable record of which CVEs were scored and
   when, precision/recall cannot be computed honestly.

The pipeline therefore writes:

| File | Semantics | Mutability |
|---|---|---|
| `data/scores/predictions.jsonl` | first prediction per `(cve_id, model_version)` | **append-only** |
| `data/scores/cve_scores.jsonl` | latest view for dashboard/API | rewritten safely |
| `data/scores/reconciled.jsonl` | KEV outcome per first prediction | rewritten on reconciliation |
| `data/scores/revisions.jsonl` | audit log of provisional → enriched re-scores | append-only |
| `data/live/state.json` | incremental cursor + last run status | atomic replace |
| `reports/pipeline_runs.jsonl` | one record per run (including failures) | append-only |
| `reports/prospective.{json,md}` | matured/pending counts + metrics | rewritten |

The dashboard and API read `cve_scores.jsonl`. The prospective report reads
`predictions.jsonl` / `reconciled.jsonl`, so display refreshes cannot change the
evaluation.

---

## 2. Sources

| Source | Endpoint | Role |
|---|---|---|
| NVD CVE API 2.0 | `services.nvd.nist.gov/rest/json/cves/2.0` | Primary incremental ingestion |
| NVD recent feed | `nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz` | Bulk fallback (last ~8 days) |
| CVE.org delta manifest | `raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json` | Early discovery of CNA-published CVEs before NVD enrichment |
| CVE.org CVE Services | `cveawg.mitre.org/api/cve/<id>` | Lookup fallback for CVEs NVD lacks |
| CISA KEV | `cisa.gov/.../known_exploited_vulnerabilities.json` | Outcome labels |
| EPSS current | `epss.cyentia.com/epss_scores-current.csv.gz` | Fair baseline at prediction time |

### Rate limits

NVD allows about **5 requests / 30 s** without a key and **50 / 30 s** with one.
The client sleeps 6.5 s between pages without a key and 0.7 s with one. Set
`NVD_API_KEY` in the environment (or GitHub secret) to make runs much faster.

### NVD windows

- Publication window: `pubStartDate` … `pubEndDate`.
- The first run uses `LOOKBACK_DAYS` (default 7). Later runs resume from
  `state.last_pub_end - 6 h`, so a boundary CVE cannot be missed.
- Windows are clamped to **120 days**, NVD's per-query limit. A full 120-day
  window is fetched in 100-day chunks; `--backfill-days` above 120 is clamped.
- `lastModified` is supported by the library but not fetched by default. The
  more targeted path is the optional provisional refresh: a small number of
  recent provisional CVEs are re-fetched individually to pick up CVSS/CPE
  enrichment.

---

## 3. One run, step by step

```powershell
python scripts/update_cves.py
```

1. Load `data/live/state.json`.
2. Compute the publication window (resume or lookback).
3. Fetch NVD API pages. On 403/429/5xx, retry with backoff, then use the recent
   feed. If both fail, exit non-zero **without advancing state**.
4. Read CVE.org's public `delta.json`; for new IDs that are neither in this NVD
   batch nor already in the ledger, fetch the CNA record from the manifest's
   `githubLink` and add it as `source="cve.org_delta"` (usually provisional,
   because CNA records often lack CVSS/CPE). NVD stays primary when it has the
   same CVE.
5. Normalise: drop `Rejected` and records without `published`, deduplicate by
   CVE ID, keep the richest copy (CVSS/description/vendor/product/CWE/CPE).
6. Attach EPSS from the current CSV (cached for 6 h) and record `epss_date`.
7. Score with the frozen LightGBM + Platt model. The same code path as the
   dashboard/API (`src.predict.Scorer`).
8. Append first predictions. Update the latest view. Record provisional rows.
9. Optionally re-fetch up to `--max-refresh` provisional CVEs (default 20) to
   pick up NVD enrichment; append a revision when the probability changes.
10. Fetch KEV and reconcile every prediction: `positive`, `negative`, `pending`,
    or `unknown`.
11. Write `reports/prospective.{json,md}`.
12. Advance `state.json` only on success; append a run record either way.

### Flags

| Flag | Effect |
|---|---|
| `--lookback-days N` | Publication window when no state exists |
| `--backfill-days N` | Historical one-off (max 120 days, the NVD range limit); `origin="backfill"`; does not advance state |
| `--max-records N` | Safety cap applied after normalisation (default 5000) |
| `--max-refresh N` | Provisional CVEs to re-check (0 disables) |
| `--no-epss` | Skip EPSS capture |
| `--no-reconcile` | Skip KEV reconciliation |
| `--no-refresh` | Skip provisional re-checks |
| `--no-cveorg` | Skip CVE.org delta discovery |
| `--max-cveorg N` | Max CVE.org records to fetch per run (default 100) |
| `--dry-run` | Fetch/score/summarise but write nothing |

Environment: `NVD_API_KEY`, `LOOKBACK_DAYS`.

---

## 4. Reconciliation semantics

Label: **KEV within 180 days of NVD publication**.

For a prediction with publication date `p`, horizon `h = 180`, buffer `b = 30`:

```
if KEV.dateAdded exists and 0 <= (KEV.dateAdded - p).days <= h:
    status = positive
elif today >= p + (h + b) days:
    status = negative
else:
    status = pending
```

`pending` is not a negative. This is the difference between an honest report and
a fake one: a live feed started today cannot have 180-day negatives, so the
report says "not yet estimable" and shows the next maturity date.

The report groups results by `origin`:

- `live` — first scored within 7 days of publication (the prospective set);
- `late` — first scored later than 7 days;
- `backfill` — historical seed, excluded from live claims.

---

## 5. Scheduling

### GitHub Actions

`.github/workflows/update_cves.yml` runs every six hours and on manual dispatch.
It:

1. installs `requirements.txt` on Python 3.11,
2. runs `scripts/update_cves.py`,
3. runs `scripts/report_prospective.py`,
4. commits `data/scores/`, `data/live/` (state; caches are ignored), and
   `reports/` (run log, prospective report, refreshed artefacts).

Required repository setting:

- **Settings → Secrets and variables → Actions → New repository secret**:
  `NVD_API_KEY` (optional but recommended).
- The workflow already requests `contents: write`.

GitHub disables scheduled workflows after 60 days without repository activity.
A manual run or any commit re-enables them.

### Windows Task Scheduler

```powershell
# register every 6 hours and run once now
powershell -ExecutionPolicy Bypass -File scripts\register_task.ps1 -RunNow

# every 2 hours
powershell -ExecutionPolicy Bypass -File scripts\register_task.ps1 -IntervalHours 2

# remove
powershell -ExecutionPolicy Bypass -File scripts\register_task.ps1 -Unregister
```

`run_update.ps1` logs stdout/stderr to `reports/scheduler.log`. The task runs
`powershell.exe -NoProfile -ExecutionPolicy Bypass -File run_update.ps1`.

---

## 6. Operating the feed

### Health checks

```powershell
# last run and cursor
Invoke-RestMethod http://127.0.0.1:8000/pipeline/status | ConvertTo-Json -Depth 6

# prospective summary
Invoke-RestMethod http://127.0.0.1:8000/prospective | ConvertTo-Json -Depth 6

# feed counts
Invoke-RestMethod "http://127.0.0.1:8000/latest?limit=5&sort=risk" | ConvertTo-Json -Depth 6
```

Dashboard → **Live feed** → **Pipeline health** shows the same state, and the
**Prospective outcomes** expander shows matured/pending counts.

### What to check after a failed run

1. `reports/pipeline_runs.jsonl` last line has `"ok": false` and `error`.
2. `data/live/state.json` has `last_status: "error"` but the previous
   `last_pub_end` is intact — the next run retries the same window.
3. If NVD is down, the run should have fallen back to the recent feed. If both
   failed, check network/DNS and the NVD status page.
4. If `refreshed` is always 0, the provisional CVEs may simply not be enriched
   yet; this is normal in the first days after publication.

### Backfills

```powershell
# 120 days of history, marked backfill, live cursor untouched
python scripts/update_cves.py --backfill-days 120
```

Backfill does not advance `state.json`, so the next live run still resumes from
the live cursor. Backfilled rows are reported separately.

### Clean rebuild (destructive)

The committed ledger is the production feed. To reproduce the bootstrap from
scratch, remove it first; otherwise the append-only guard will skip every CVE
already present:

```powershell
Remove-Item data\scores\*.jsonl, data\live\state.json, reports\prospective.*, reports\pipeline_runs.jsonl -ErrorAction SilentlyContinue
python scripts\update_cves.py --lookback-days 7 --no-refresh
```

This is the command used for the 2026-12-01 bootstrap (3,887 predictions). It is
not part of the scheduled job and should be run deliberately.

---

## 7. Storage and retention

- `predictions.jsonl` grows by roughly the number of newly published CVEs
  (~1–2k/week). At ~1 KB per row, a year is tens of MB.
- `cve_scores.jsonl` has one row per CVE and is rewritten; same order of size.
- Caches (`epss_current.csv.gz`, `nvdcve-2.0-recent.json.gz`, `kev.json`,
  `cveorg_delta.json`) are ignored by git and re-downloaded as needed.
- Do not commit `data/raw/` or `.venv/`; `.gitignore` and `.dockerignore`
  already exclude them.

If the ledger becomes large, archive old years to a separate file and keep the
last 12 months hot. The code reads the whole file, so this is a deliberate
operational choice, not automatic.

---

## 8. Security and honesty notes

- `NVD_API_KEY` is read from the environment; never commit it. Streamlit Cloud
  exposes secrets via `st.secrets`, and `app/Home.py` bridges it into the
  environment.
- The API is read-only except `/score`. It does not expose a write/reconcile
  endpoint.
- No prediction is deleted or overwritten. Revisions are append-only.
- The live feed is **not** a claim of real-time detection, and the model does
  **not** beat EPSS on the historical test. The prospective report is the place
  where that claim will be tested, once sufficient outcomes mature.
- `origin` exists so a backfilled or late row can never be silently presented as
  a genuine live prediction.
