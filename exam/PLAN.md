# Exam delivery plan and acceptance criteria

## Narrative

Use four identities and 120 synthetic incident reports to explain six findings. The jury can inspect a before/after matrix, response evidence, stored-state checks, and the source of each fix.

## Implementation

Run the same Python API contract in two Docker containers with isolated SQLite volumes. Keep services on host loopback. Seed a private report, a read-only reviewer grant, and enough reports to measure the page-size limit.

## Verification

Start from empty Casefile volumes. Test six baseline failures and six hardened controls. Test the owner, reviewer, administrator, bio update, owner edit, normal page, and denied-action audit events. Fail on unexpected results or missing services.

## Reproduction and evidence

Pin Nix inputs, Docker base digest, Python package hashes, and Node package versions. Run the complete path through `exam/reproduce.sh` locally and in GitHub Actions. Generate the HTTP evidence, HTML comparison, sanitized Bruno outcomes, real Chromium screenshots, and SHA-256 manifest from that run.

## Acceptance

- Both services become healthy after a clean reset.
- All six baseline findings and six hardened outcomes are observed.
- Legitimate operations preserve their expected behavior.
- Bruno passes in both environments.
- The report, screenshots, and manifest correspond to one completed run.
- CI executes the same command and uploads the evidence bundle.
