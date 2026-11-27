# Casefile API, exam edition

**Subject:** Analyse et sécurisation d’une API REST vulnérable.

This runnable case study uses Python, FastAPI, Docker Compose, Bruno, and a Python comparison runner. All users, reports, and credentials are synthetic. The two services use separate SQLite volumes and the same deterministic fixture. Port 18080 is the baseline. Port 18081 is the hardened API.

## Run from a clean checkout

Requirements are Docker Compose and Python 3 with `requests` installed. Run `python3 -m pip install -r exam/requirements.txt` if the host lacks `requests`.

```bash
bash exam/run.sh
```

The script removes the two named lab volumes, rebuilds both services, waits for their health checks, and runs the same cases against each. It writes `reports/exam/evidence.json` and `reports/exam/report.html`. Open `report.html` in a browser. The script returns a nonzero exit code if a service is unavailable or an expected result fails. To rerun without resetting fixture data, use `python3 exam/compare.py`.

Open `exam/bruno` in Bruno. Select `Before` or `After`, then run the collection in sequence. Both environments assert their own expected outcomes. The Python comparison runner adds owner, reviewer, administrator, persisted-state, and audit checks.

With Node.js available, `bash exam/run-bruno.sh` runs both environments through Bruno CLI 4.4.0. It writes sanitized summaries to `reports/exam/bruno-before.json` and `reports/exam/bruno-after.json`. The sanitizer removes credentials and bearer tokens from Bruno's raw output.

## Access policy

| Identity | Report R-001 | Admin export | Own profile bio | Own role |
|---|---|---|---|---|
| Alice, owner | Read | Denied | Edit | Server controlled |
| Bob, reviewer | Read | Denied | Edit | Server controlled |
| Eve, unrelated investigator | Denied | Denied | Edit | Server controlled |
| Admin | No automatic report grant | Read index | Edit | Server controlled |

The baseline intentionally omits the report read check, the admin role check, and the profile role protection. The hardened service enforces those policies. The comparison verifies both restricted and legitimate operations. Audit entries for denied actions are verified through an admin-only endpoint.

## Files

- `app.py` implements both policies through `LAB_MODE`.
- `compare.py` records the real HTTP responses and renders an evidence report.
- `bruno/` is a runnable API client collection with before and after environments.
- `compose.yaml` starts the isolated services with health checks and loopback-only host ports.
- `PLAN.md` records the delivery plan and acceptance criteria.

## Exam demonstration

1. Explain the access matrix and show the Docker health checks.
2. Open the Bruno collection and run `Before` with Eve, then `After` with Eve.
3. Show that Alice and Bob can still read R-001, and the admin can export the index.
4. Open the generated HTML report and JSON evidence. Show the source line that performs each authorization check.
5. Explain why an HTTP status alone is insufficient for the profile test. The runner reads the profile again to verify the stored role.

The original Rust notes lab remains in the repository as source material. Its documentation and older result template describe a separate prototype and must not be cited as evidence for this Python exam edition.
