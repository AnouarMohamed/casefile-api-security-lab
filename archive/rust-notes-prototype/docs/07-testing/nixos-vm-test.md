# Testing Specification — NixOS VM Test

This document specifies the declarative, hermetic NixOS VM integration test (`nix/tests/vm-test.nix`).

---

## 1. Why NixOS VM Testing?

Traditional security testing often suffers from "works on my machine" issues: database versions differ, attack tools vary across OS distributions, and networking conditions fluctuate.

By defining an end-to-end virtual machine test in Nix:
1. **Zero External State**: The test instantiates an ephemeral Linux VM containing PostgreSQL, the compiled API binaries, and Python attack runners.
2. **Deterministic Sequence**: Database migrations, seeding, service bootstrapping, attack execution, and report generation run in lockstep.
3. **Reproducible Proof**: Any evaluator on any machine running `nix flake check` executes the identical attack sequence and observes the exact same results.

---

## 2. Test Architecture & Node Topology

The test spins up an isolated VM environment with two logical nodes (or a self-contained test machine with separate network namespaces):

```
+-----------------------------------------------------------+
|                      NixOS Test VM                        |
|                                                           |
|  +---------------------+         +---------------------+  |
|  |     PostgreSQL      |         |     Test Runner     |  |
|  |     Port: 5432      |<--------|   (Python Suite)    |  |
|  |  (Database: notes)  |         +----------+----------+  |
|  +----------^----------+                    |             |
|             |                               |             |
|  +----------+----------+                    |             |
|  |   api-vulnerable    |<-------------------+             |
|  |     Port: 8080      |        Phase 1: Exploit All     |
|  +---------------------+                                  |
|                                             |             |
|  +---------------------+                    |             |
|  |     api-secure      |<-------------------+             |
|  |     Port: 8081      |        Phase 2: Block All       |
|  +---------------------+                                  |
+-----------------------------------------------------------+
```

---

## 3. Test Execution Lifecycle

The test script inside `nix/tests/vm-test.nix` executes the following sequence:

1. **Node Startup**:
   - Boot VM with systemd services.
   - Wait for PostgreSQL to accept TCP connections on `127.0.0.1:5432`.
   - Run `migrations/0001_init.sql` and `fixtures/seed.sql`.

2. **Phase 1: Vulnerable Version (v1)**:
   - Start `api-vulnerable` on `http://127.0.0.1:8080`.
   - Wait for HTTP endpoint `GET /health` to respond with `200 OK`.
   - Execute functional test suite: `python3 tests/functional/test_parity.py --target http://127.0.0.1:8080` -> **Must Pass**.
   - Execute exploit suite: `./exploits/run_all.sh http://127.0.0.1:8080` -> **Must achieve 12/12 EXPLOITED**.
   - Stop `api-vulnerable` service.

3. **Phase 2: Database Reset**:
   - Re-run `migrations/0001_init.sql` and `fixtures/seed.sql` to restore clean seed state.

4. **Phase 3: Secure Version (v2)**:
   - Start `api-secure` on `http://127.0.0.1:8081`.
   - Wait for `GET /health` to respond with `200 OK`.
   - Execute functional test suite: `python3 tests/functional/test_parity.py --target http://127.0.0.1:8081` -> **Must Pass**.
   - Execute exploit suite: `./exploits/run_all.sh http://127.0.0.1:8081` -> **Must achieve 12/12 BLOCKED (0 EXPLOITED)**.
   - Stop `api-secure` service.

5. **Phase 4: Assertion & Result Export**:
   - Verify that all exploit results match the expected truth table.
   - Write out `reports/vm-test-results.json`.
   - Complete VM test with return code 0.

---

## 4. Running the VM Test

To trigger the complete test:
```bash
nix build .#checks.x86_64-linux.vm-test -L
```
Or via flake check:
```bash
nix flake check -L
```
