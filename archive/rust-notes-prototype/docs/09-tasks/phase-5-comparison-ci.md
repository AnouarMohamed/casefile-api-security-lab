# Phase 5 Tasks: Comparison, Nix VM Tests & CI (T056–T060)

This phase automates comparison benchmarking, static analysis verification, and declarative NixOS integration testing.

---

### Task T056: Functional Parity Test Suite
- **Goal**: Implement `tests/functional/test_parity.py` covering all 10 core business flows.
- **Acceptance Criteria**: Script runs cleanly via standard library Python.

---

### Task T057: Parity Verification
- **Goal**: Run `test_parity.py` against both `127.0.0.1:8080` (v1) and `127.0.0.1:8081` (v2).
- **Acceptance Criteria**: Both versions score 10/10 Passed (100% parity).

---

### Task T058: Semgrep SAST Rule Authoring
- **Goal**: Create `semgrep/rules.yaml` rules covering format string SQL queries, missing auth checks, and weak hashing.
- **Acceptance Criteria**: Flags vulnerabilities in v1, produces zero findings on v2.

---

### Task T059: NixOS Hermetic VM Test
- **Goal**: Implement `nix/tests/vm-test.nix` spinning up Postgres, v1, v2, and the full test suite.
- **Acceptance Criteria**: `nix flake check` or `nix build .#checks.vm-test` passes completely without network access.

---

### Task T060: Automated Comparison Report Generation
- **Goal**: Produce `reports/comparison.md` summarizing exploit matrix, scanner findings, performance overhead, and functional parity.
- **Acceptance Criteria**: Generates comprehensive final report ready for grading.
