# Sentinel AI

[![CI](https://github.com/AnirudhM007/Sentinel-AI-SOC-Platform/actions/workflows/ci.yml/badge.svg)](https://github.com/AnirudhM007/Sentinel-AI-SOC-Platform/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Practice a security investigation on your own laptop. Load a synthetic log or packet capture, inspect the events behind an alert, then export a JSON or PDF incident report. The six bundled cases run in mock mode without API keys or a paid SIEM.

**Start with a question.** Eleven SSH logins fail on `srv-edge-01`. Seven seconds after the last failure, a login succeeds. Was the account compromised? The [sample log](backend/app/scenarios/data/scenario_1_ssh_bruteforce.log) gives you evidence to investigate.

| Time | Evidence from the sample | What to check |
| --- | --- | --- |
| 22:15:01–22:15:35 | Eleven failures from `198.51.100.45` across several accounts | How many targeted the account that eventually logged in? |
| 22:15:42 | SSH accepted a password for `ubuntu` | Was the address expected for this user? |
| 22:15:43–22:15:50 | A session opened and `sudo` ran `whoami` | Was this an authorized administrative session? |

The account-specific alert counts **four** preceding failures for `ubuntu`. The source-wide alert counts **eleven**. Compare the alert evidence with the full log before drawing a conclusion.

[Run locally](#run-locally) · [Try a case](#try-a-case) · [Architecture](ARCHITECTURE.md) · [Contribute](CONTRIBUTING.md)

## Run locally

```sh
git clone https://github.com/AnirudhM007/Sentinel-AI-SOC-Platform.git
cd Sentinel-AI-SOC-Platform
```

### Without Docker

Use Python 3.12 and Node.js 24 with npm. Open two terminals at the repository root. No configuration file is required for a fresh checkout.

**Terminal 1 — API**

Windows PowerShell

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run_backend.py
```

macOS or Linux

```sh
cd backend
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python run_backend.py
```

**Terminal 2 — web app**

```sh
cd frontend
npm ci
npm run dev
```

Open [Sentinel](http://localhost:5173/) and check [API health](http://127.0.0.1:8008/api/health). With the default settings you should see `"status": "healthy"` and `"mode": "mock"`. If the dashboard cannot connect, check the API first. The [Vite proxy](frontend/vite.config.ts) expects port 8008.

### With Docker Compose

From the repository root, run `docker compose up --build`. Open [Sentinel](http://127.0.0.1:5173/). Stop the services with `docker compose down`. Compose stores its SQLite database in the `backend_data` volume. The non-Docker setup uses `backend/sentinel.db` instead.

> **Upgrading an older Compose setup?** Back up any existing container's `/app/sentinel.db` before rebuilding. The new Compose configuration places the database under `/app/storage` so it persists in the named volume.

## Try a case

1. Choose **Explore demo** for a read-only walkthrough. To run an investigation, open **Import & demos** in the dashboard.
2. Choose **SSH Authentication Brute Force** and select **Load sample** once. You should see 14 imported events. Repeating the import adds another copy.
3. Select **View alerts** and find **Successful Auth Post-Failures (ubuntu)**. Choose **Inspect**, then **Investigate**.
4. Compare the report timeline with **Logs**. The report covers the selected evidence, which can be a subset of the import. Review the technique mappings and agent steps, then choose **Export PDF** or **Export JSON**.

### Six bundled cases

| Sample | Events | What to look for |
| --- | ---: | --- |
| SSH authentication | 14 | Repeated failures followed by a successful login |
| Windows authentication | 9 | Event 4625 failures, a 4624 success and a 4672 privilege assignment |
| Privilege escalation | 3 | Account creation and command activity |
| Outbound traffic | 10 | Repeated connections to the same destination |
| Benign operations | 9 | No rule alerts with the default settings. A statistical outlier may still appear. |
| Packet capture | 16 | Traffic grouped by destination, with packet metadata for review |

The [fixtures](backend/app/scenarios/data) are synthetic. [API tests](backend/tests/test_api.py) check the imported event counts, key rule results and the SSH report flow.

## How the investigation works

- **Ingest.** The [normalizer](backend/app/parsers/normalizer.py) converts Linux authentication logs, Windows event CSV, generic CSV/JSON and PCAP/PCAPNG files into a common event format.
- **Detect.** [Rules](backend/app/detection/rules.py) identify patterns in an import. [Isolation Forest](backend/app/ml/model.py) separately flags hosts that differ from a synthetic baseline. An outlier alone cannot establish malicious intent.
- **Investigate.** A [LangGraph workflow](backend/app/agents/workflow.py) handles triage, log analysis, indicator lookup, MITRE ATT&CK mapping, incident analysis, validation and reporting. The default mock configuration uses local logic and simulated intelligence.
- **Review.** Use the React console or [FastAPI docs](http://127.0.0.1:8008/docs) to inspect events, alerts and reports. A human decides what action to take.

## Data and limitations

Start with the bundled cases. Keep the local app on your own machine. Imported data persists in the database, and exported reports may contain sensitive details. Check [provider settings](backend/app/config.py) before using other data. Live integrations can send information to external services.

The model trains on simulated hosts. Real environments have different baselines, and sample results do not establish detection accuracy. Check conclusions against the source events. The [hosted configuration](backend/app/database.py) uses PostgreSQL and differs from the local SQLite setup.

## Contributing

See the [contributor guide](CONTRIBUTING.md) for test commands and small tasks. The [MIT license](LICENSE) covers the project.
