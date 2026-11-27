# Testing Specification — Functional Parity Tests

This document defines the functional test suite (`tests/functional/test_parity.py`).

---

## 1. Purpose & Principle

Security hardening must **never** break normal, authorized business functionality. A secure API that rejects valid users is broken.

The functional parity suite exercises legitimate user workflows across all features of the application. It **must pass 100% on both**:
- `api-vulnerable` (v1) on `http://127.0.0.1:8080`
- `api-secure` (v2) on `http://127.0.0.1:8081`

---

## 2. Test Scenarios Covered

The parity suite covers the following 10 end-to-end user journeys:

### Test Case 1: User Registration & Authentication (Happy Path)
- Register a fresh user with valid credentials.
- Authenticate via `POST /auth/login`.
- Verify receipt of a valid Bearer JWT.
- Retrieve profile via `GET /users/me`.

### Test Case 2: Note Lifecycle (CRUD on Owned Notes)
- `POST /notes`: Create a note.
- `GET /notes/{id}`: Retrieve own note by ID.
- `PUT /notes/{id}`: Modify title and content.
- `DELETE /notes/{id}`: Delete note and verify subsequent requests return `404 Not Found`.

### Test Case 3: Legitimate Note Sharing Workflow
- User A creates a note.
- User A shares the note with User B (`POST /notes/{id}/share`).
- User B successfully reads the shared note via `GET /notes/{id}`.
- User B lists notes via `GET /notes` and observes User A's note in the list.

### Test Case 4: Search Functionality
- Create notes with specific keywords ("RustLang", "AxumFramework").
- Call `GET /notes/search?q=RustLang`.
- Verify only matching notes are returned.

### Test Case 5: Valid External Content Import
- Call `POST /notes/import` with a legitimate mock URL.
- Verify imported content is persisted and returned.

### Test Case 6: Legitimate Admin Operations
- Authenticate as seed admin (`alice`).
- Call `GET /admin/users` and verify user list is returned.
- Create a temporary user and delete them via `DELETE /admin/users/{id}`.

### Test Case 7: Pagination Controls
- Query `GET /notes?page=1&per_page=2`.
- Verify pagination metadata (`page`, `per_page`, `total`, `data` array length).

### Test Case 8: Profile Updating
- Call `PATCH /users/me` with valid `bio` and `email`.
- Verify profile updates reflect in subsequent `GET /users/me`.

### Test Case 9: Authentication Enforcement (Unhappy Path)
- Attempt `GET /notes` without `Authorization` header -> Expect `401 Unauthorized`.
- Attempt `GET /notes` with malformed token -> Expect `401 Unauthorized`.

### Test Case 10: Non-Existent Resources
- Request non-existent note UUID -> Expect `404 Not Found`.

---

## 3. Running the Parity Tests

The test suite runs against any target URL:

```bash
# Against v1
python3 tests/functional/test_parity.py --target http://127.0.0.1:8080

# Against v2
python3 tests/functional/test_parity.py --target http://127.0.0.1:8081
```

### Expected Output:
```
============================= PARITY TEST SUITE =============================
Target: http://127.0.0.1:8081
[PASS] Test 01: User Registration and Login
[PASS] Test 02: Note CRUD Lifecycle
[PASS] Test 03: Legitimate Note Sharing
[PASS] Test 04: Keyword Search
[PASS] Test 05: Legitimate Import
[PASS] Test 06: Admin Operations
[PASS] Test 07: Pagination Bounds
[PASS] Test 08: Profile Update
[PASS] Test 09: Unauthorized Request Rejection
[PASS] Test 10: Non-Existent Resource Handling
=============================================================================
Results: 10 Passed, 0 Failed (100% Parity)
```
