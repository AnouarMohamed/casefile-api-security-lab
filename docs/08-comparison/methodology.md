# Comparison Methodology

This document outlines the comparative methodology used to evaluate `api-vulnerable` (v1) against `api-secure` (v2).

---

## 1. Principles of Fair Comparison

To ensure objective and defensible conclusions, the comparison satisfies four core criteria:

1. **Strict Contract Equivalence**:
   Both API versions expose the exact same OpenAPI 3.1 contract (`docs/03-api-spec/openapi.yaml`). The secure version is not a redesigned API with different routes; it is the same service hardened in place.
2. **Identical Initial State**:
   Both versions start from the identical database schema (`migrations/0001_init.sql`) and deterministic seed state (`fixtures/seed.sql`).
3. **Identical Test Harness**:
   Both versions are probed using the exact same exploit scripts (`exploits/E01` to `E12`) and the exact same parity tests (`tests/functional/test_parity.py`).
4. **Hermetic Environment**:
   All dependencies and system tools are pinned via Nix (`flake.lock`), ensuring identical behavior across disparate host machines.

---

## 2. Evaluation Axes

The comparison is evaluated across five distinct dimensions:

### Axis 1: Exploit Resistance (Primary Deliverable)
- **Metric**: Binary result (`EXPLOITED` vs `BLOCKED`) across all 12 OWASP-mapped test scripts.
- **Success Criteria**:
  - `api-vulnerable`: 12/12 `EXPLOITED` (100%).
  - `api-secure`: 0/12 `EXPLOITED` (0%), 12/12 `BLOCKED` (100%).

### Axis 2: Functional Parity
- **Metric**: Pass rate of legitimate user workflows.
- **Success Criteria**: 100% pass on both v1 and v2.

### Axis 3: Static & Dynamic Scanner Findings
- **Metric**: Total count and severity of automated findings (Semgrep, Nuclei, cargo-audit).
- **Success Criteria**: Reduction of critical/high findings from >10 in v1 to 0 in v2.

### Axis 4: Performance & Latency Overhead
- **Metric**: Latency percentiles ($p_{50}$, $p_{95}$, $p_{99}$) and throughput (req/s) measured with `oha`.
- **Purpose**: Quantify the realistic runtime cost of defensive measures (Argon2id password hashing, rate-limiting locks, body validation, token verification).

### Axis 5: Supply Chain & Binary Metrics
- **Metric**: Binary size, total dependency count (`cargo tree`), build duration, and Software Bill of Materials (SBOM) diff.

---

## 3. Data Collection Pipeline

The data collection process is automated via `scripts/generate-comparison.py`:
1. Executes `exploits/run_all.sh` against v1 and saves `reports/v1-exploits.json`.
2. Executes `exploits/run_all.sh` against v2 and saves `reports/v2-exploits.json`.
3. Runs parity tests and records test statistics.
4. Executes benchmark workload (`oha -n 2000 -c 50 http://127.0.0.1:PORT/notes`) and records latency.
5. Emits `reports/comparison.md` populated with the results matrix.
