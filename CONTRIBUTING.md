# Contributing to Sentinel AI

Use a small, reproducible example to show what changed. Synthetic logs and expected outcomes make detection changes much easier to review.

## Run the checks

Fork the repository, clone your fork and create a branch. Follow the [local setup](README.md#without-docker) to install the dependencies. Run each check from the indicated directory.

| Check | Directory | Command |
| --- | --- | --- |
| Backend on Windows | `backend` | `.\.venv\Scripts\python.exe -m pytest tests -q` |
| Backend on macOS or Linux | `backend` | `.venv/bin/python -m pytest tests -q` |
| Web build and types | `frontend` | `npm ci` then `npm run build` |

The backend tests run against a temporary SQLite database with mock providers. They do not need a running server or API keys. To check just the sample imports and report export, replace `tests` with `tests/test_api.py`. The [CI workflow](.github/workflows/ci.yml) runs both jobs on pull requests to main.

## What to include

- **Bug report.** Give your OS, Python and Node versions, steps, expected result and actual result. Include a sample name or a minimal synthetic fixture. Remove credentials, real customer data and private network details.
- **Detection or parser change.** Add a positive example and a normal or unrelated example that should stay quiet. Assert the rule ID and relevant evidence. Avoid relying on alert order or exact anomaly scores. See [detection tests](backend/tests/test_detection.py) and [parser tests](backend/tests/test_parsers.py).
- **Investigation change.** Keep evidence tied to source events. Exercise the default mock path and document any new data sent to external services.
- **Interface change.** Check a narrow screen, keyboard navigation, and empty, loading and error states. Include a screenshot using synthetic data when useful.

## Small tasks to start with

1. Add a parser fixture with a missing optional Windows CSV field and document the expected normalized value.
2. Test a PDF request for an unknown investigation ID and assert the API returns 404.
3. Try a fresh setup on a different OS and report the first instruction that needs clarification.

## Submit a change

Keep each pull request focused on one behavior. Explain how to reproduce the issue, summarize your fix and list the checks you ran. Target `main`. Be respectful in issues and reviews.
