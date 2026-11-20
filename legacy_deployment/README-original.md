# Khaled AI — SQL Injection Detection Platform

Owner: المهندس خالد أحمد مسعد مصلح سلمان
Khaled Ahmed Masaad Musleh Salman · khalidsalman7140@gmail.com

**ابدأ بفتح START_HERE_AR.html في المتصفح** — دليل عربي كامل للتنزيل، VS Code، Render، Colab، Google Drive وAPI.
**ACADEMIC_REPORT_AR.html** — التقرير العلمي ومصادر البيانات والخوارزميات والنتائج والقيود.
يمكن طباعة ملفي HTML إلى PDF من المتصفح. لا تحتاج الواجهة إلى خدمة نماذج مدفوعة أو API key خارجي.

## Quick start (Python 3.12)

```sh
python -m venv .venv
# Windows:
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers
# Linux/macOS:
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

Open http://127.0.0.1:8000 . Do NOT open index.html directly. Windows: run_windows.bat is an alternative.
No training is needed to use the included model. Runtime is independent of training CSVs.

## What is real

- Primary data downloaded and audited: SQLiV3 JSON (30,864) + SQLiV2 UTF-16 CSV (33,761).
- 46,043 unique cleaned primary inputs; train 33,158 / validation 8,757 / internal test 4,128.
- Four baseline settings across Logistic Regression, ComplementNB, calibrated LinearSVC.
- Final model: character/word TF-IDF + calibrated linear SVM; 8,163 train-only synthetic context wrappers.
- Baseline external failures are preserved; final external confirmation has 4,000 new selected inputs.
- Final external: Accuracy 92.85%, Precision 99.14%, Recall 86.45%, F1 92.36%, FPR 0.75%.
- Internal: Accuracy 99.64%, Precision 98.57%, Recall 99.28%, F1 98.92%, FPR 0.29%.
- 66 unit/integration tests and 19 local HTTP/browser/restart checks passed (see reports/).

## Critical caveats

Superviz data are synthetic. Both external samples are byte-window convenience samples,
not uniform random rows. Same external schema and some campaign/template identifiers
are shared between diagnostic and confirmation; only normalized/template-fingerprint
sample overlaps are excluded. The first external sample informed augmentation, so
it is DEVELOPMENT evidence, not the final unbiased benchmark. No external rows were
used to fit TF-IDF or the classifier. No production websites were independently validated.
There are 271 false negatives and 15 false positives in final confirmation.
Text `1` is a known high-score false positive; educational SQL may be flagged.
JSON analyzes string leaf values only: typed number/bool/null values are explicitly
skipped, never declared safe. Text/form strings are still truly model-scored.
Calibration is internal to training and not group-aware; scores are not guarantees.
Detection does not prevent SQLi: use parameterized queries and least privilege.
Do not submit real passwords/tokens/PII. Never load untrusted joblib/pickle models.

## Render

Deploy repository CONTENTS (not the ZIP) with artifacts/model.joblib and metadata.json.
Build: `pip install --no-cache-dir -r requirements.txt`; start: `sh start.sh`; health: `/health`.
`.python-version` fixes branch 3.12; worker count is 1; $PORT is handled automatically.
`render.yaml` is included. Optional environment: API_KEY, ALLOWED_ORIGINS,
RATE_LIMIT_PER_MINUTE (60 default). The app does not auto-load .env files.
Free-plan limits and account requirements can change: https://render.com/docs/free .
No Render, Docker, Colab account deployment, physical phone or Windows run is claimed.

## API

POST /api/analyze: {"mode":"text","content":"wireless headphones"}
Modes: text, json, form, http. JSON content is a serialized JSON STRING.
GET /health, GET /api/model, /docs, /openapi.json.
`examples/client.py` demonstrates a real external process calling the API.
`examples/parameterized_queries.py` demonstrates SQL prevention safely in local SQLite.

## Reproduce

```sh
python -m pip install -r requirements-training.txt
python reproduce.py
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m playwright install chromium
python verify_e2e.py
```

Stop the server/back up first: reproduce.py overwrites artifacts. Raw snapshots,
clean splits, selected external data and prediction CSVs are included in the FULL
archive. Code-only + model archives can run but need the data/report archive to
reproduce all scientific tests. Deploy-ready excludes training corpora intentionally.
Model persists through restart because it is shipped in the repository, not trained
into ephemeral service storage. No claim of free/always-on hosting or bypassing
Genspark/Google/Render subscription/download restrictions.

## Google Drive / phone

Download the full ZIP. In your phone Files app, Share -> Save to Drive, or upload it
via drive.google.com. No Google Drive account connection was available for automatic
copying. The Colab notebook includes an OPTIONAL drive.mount authorization cell and
copies the archive to MyDrive/Khaled_SQLi_Platform after YOU approve.
Open the notebook through https://colab.research.google.com/ . Proxy URL is temporary.

## Rights

See LICENSE, THIRD_PARTY_NOTICES.md and licenses/. Dataset mirror declares MIT; the
complete original upstream collection-rights chain was not independently verified.
Project-specific code/UI/owner branding rights remain with the named owner; third-party
rights remain with their respective owners. User-supplied photo is bundled locally.
