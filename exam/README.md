# Casefile API, exam edition

**Subject:** Analyse et sécurisation d’une API REST vulnérable.

This runnable case study uses Python, FastAPI, Docker Compose, Bruno, Nix, and GitHub Actions. All users, reports, and credentials are synthetic. The two services use separate SQLite volumes and the same 120-report fixture. Port 18080 is the baseline. Port 18081 is the hardened API.

## Run from a clean checkout

Requirements are Docker Compose, Python 3, Node.js, and npm. The comparison runner uses only the Python standard library on the host. The complete run installs the exact Node packages from `exam/package-lock.json`. Playwright downloads Chromium on first use when no `CHROMIUM_PATH` is provided.

```bash
bash exam/reproduce.sh
```

The script removes the two named lab volumes, rebuilds both services, waits for their health checks, runs the same cases against each, executes Bruno in both environments, takes two browser screenshots, and writes a SHA-256 manifest. It exits nonzero if a test or capture fails. The generated files are in `reports/exam/`. Open `report.html` in a browser.

With Nix installed, use `nix develop --command bash exam/reproduce.sh`. The root `flake.lock` pins the development tools, the Dockerfile pins the Python base image digest, `requirements.lock` pins and hashes Python packages, and `package-lock.json` pins Node packages. The same command runs in `.github/workflows/exam.yml`. `nix flake check` validates the source derivation.

Open `exam/bruno` in Bruno. Select `Before` or `After`, then run the collection in sequence. Both environments assert their own expected outcomes. The Python comparison runner adds owner, reviewer, administrator, persisted-state, and audit checks.

`bash exam/run-bruno.sh` runs both environments through Bruno CLI 4.4.0. It writes sanitized summaries to `reports/exam/bruno-before.json` and `reports/exam/bruno-after.json`. The sanitizer removes credentials and bearer tokens from Bruno's raw output. `bash exam/run.sh` is the shorter Docker and Python comparison only.

## Access policy

| Identity | Report R-001 | Edit R-001 | Admin export | Own profile bio | Own role |
|---|---|---|---|---|---|
| Alice, owner | Read | Edit | Denied | Edit | Server controlled |
| Bob, reviewer | Read | Denied | Denied | Edit | Server controlled |
| Eve, unrelated investigator | Denied | Denied | Denied | Edit | Server controlled |
| Admin | No automatic report grant | Denied | Read index | Edit | Server controlled |

The baseline demonstrates six findings across report reads, report edits, admin access, profile role assignment, password-hash exposure, and page-size limits. The hardened service enforces those policies. The comparison verifies both restricted and legitimate operations, including persisted state. Audit entries for denied actions are verified through an admin-only endpoint.

## Files

- `app.py` implements both policies through `LAB_MODE`.
- `compare.py` records the real HTTP responses and renders an evidence report.
- `bruno/` is a runnable API client collection with before and after environments.
- `compose.yaml` starts the isolated services with health checks and loopback-only host ports.
- `PLAN.md` records the delivery plan and acceptance criteria.
- `reproduce.sh` runs the complete local and CI evidence path.
- `capture.mjs` takes real browser screenshots and hashes the evidence files.

## Exam demonstration

1. Explain the access matrix and show the Docker health checks.
2. Open the Bruno collection and run `Before` with Eve, then `After` with Eve.
3. Show that Alice and Bob can still read R-001, Alice can edit it, and the admin can export the index.
4. Open the generated HTML report and JSON evidence. Show the source line that performs each authorization check.
5. Explain why an HTTP status alone is insufficient for the profile test. The runner reads the profile again to verify the stored role.

The original Rust notes lab remains in the repository as source material. Its documentation and older result template describe a separate prototype and must not be cited as evidence for this Python exam edition.
