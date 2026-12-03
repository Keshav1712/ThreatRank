# ThreatRank deployment

Everything below is done once. After that, GitHub Actions keeps the data fresh
and both apps stay online without your PC.

**You need:** a GitHub account, a Streamlit Community Cloud account (sign in
with GitHub), a container host account (Render or Fly.io), and an NVD API key
from <https://nvd.nist.gov/developers/request-an-api-key>.

Keep the key in exactly three places, never in git:

| Place | Variable |
|---|---|
| GitHub repo secret | `NVD_API_KEY` |
| Streamlit Cloud app secrets | `NVD_API_KEY` |
| API host environment | `NVD_API_KEY` |

`.streamlit/secrets.toml` and `.env` are gitignored. Do not commit them.

---

## 1. Push to GitHub

Create an empty **public** repository named `threatrank` (no README, no
`.gitignore`), then from the project folder:

```powershell
git remote add origin https://github.com/<your-user>/threatrank.git
git branch -M master
git push -u origin master
```

`models/` and `data/processed/cve_dataset.parquet` (49 MB) are already tracked,
so the deployed app can score without retraining.

## 2. Add the NVD secret and run the job once

1. Repo → **Settings → Secrets and variables → Actions → New repository secret**
2. Name `NVD_API_KEY`, paste the key.
3. Repo → **Actions → Update CVE scores → Run workflow**.
4. Confirm it finishes green and pushes a commit touching `data/scores/`,
   `data/live/state.json`, and `reports/`.

If the run is green but commits nothing, that is normal when no new CVEs were
published.

## 3. Dashboard on Streamlit Community Cloud

1. <https://share.streamlit.io> → **Create app** → **Deploy a public app from
   GitHub**.
2. Repository `threatrank`, branch `master`, main file path `app/Home.py`.
3. **Advanced settings** → Python **3.11** → paste secrets:

   ```toml
   NVD_API_KEY = "your-key"
   ```

4. **Deploy**. First boot takes 1–2 minutes (`models/` load plus the parquet).
5. Under **Settings → General**, set the app URL to `threat-rank` →
   `https://threat-rank.streamlit.app`.

`packages.txt` installs `libgomp1` for LightGBM; no extra system packages are
needed.

## 4. API on a container host

The `Dockerfile` already listens on `$PORT` and installs `libgomp1`.

### Render

1. **New → Web Service** → connect the `threatrank` repo.
2. Language **Docker**, branch `master`.
3. Instance type: **512 MB works for `/score`, `/cve`, `/latest`,
   `/prospective`; choose 1 GB if you want `/ranked`** (it loads the full
   parquet).
4. Environment variables:

   ```
   NVD_API_KEY=your-key
   CORS_ORIGINS=https://threat-rank.streamlit.app
   ```

5. Health check path `/health`.
6. Deploy, then open `https://<service>.onrender.com/docs`.

The free instance sleeps after ~15 minutes idle. The first request afterwards
takes 60–90 seconds because the model loads at startup. That is expected; say
so in the README rather than calling the API "always-on".

### Fly.io (alternative, stays warm)

```powershell
fly launch --dockerfile Dockerfile --name threatrank-api
fly secrets set NVD_API_KEY=your-key CORS_ORIGINS=https://threat-rank.streamlit.app
fly deploy
```

Keep one machine of at least 512 MB running to avoid cold starts.

## 5. Verify from another machine

- `https://threat-rank.streamlit.app` loads, Search returns a score, Live feed
  shows rows, light mode is readable.
- `https://<api-host>/health` returns `status: ok` and a non-zero
  `live_feed_count`.
- `/latest?limit=1` and `/prospective` return JSON.
- The dashboard keeps updating after a scheduled run (the app rebuilds on each
  bot commit).

## 6. Ongoing behaviour

- The workflow runs every 6 hours (GitHub cron is UTC and may start a few
  minutes late).
- Each bot commit triggers a Streamlit Cloud rebuild. This is normal.
- Render also redeploys on each bot commit, so the API picks up new scores but
  restarts briefly (~45 s model load). If you turn auto-deploy off, the API
  serves the snapshot from its last build instead.
- GitHub pauses scheduled workflows after 60 days without repository activity;
  the bot's own commits prevent that. A manual run re-enables them.
- The model is frozen. The scheduled job only scores and reconciles; retraining
  is a separate manual action with a new snapshot.
