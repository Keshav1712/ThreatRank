# Live pipeline working directory

- `state.json` — incremental cursor (committed, so the next scheduled run
  resumes from the right window).
- `epss_current.csv.gz` — cached EPSS download (ignored by git).
- `nvdcve-2.0-recent.json.gz` — cached NVD recent feed (ignored by git).
- `kev.json` — cached CISA KEV catalog (ignored by git).
- `cveorg_delta.json` — cached CVE.org delta manifest (ignored by git).

The scored ledgers live in `data/scores/`:

- `predictions.jsonl` — append-only first prediction per `(cve_id,
  model_version)`.
- `cve_scores.jsonl` — latest dashboard/API view.
- `reconciled.jsonl` — KEV outcome per prediction.
- `revisions.jsonl` — audit trail for provisional → enriched re-scores.
