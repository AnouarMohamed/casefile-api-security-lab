#!/usr/bin/env python3
"""Functional Parity Test Suite for the Notes API Security Lab.

Validates that both api-vulnerable (v1) and api-secure (v2) support
legitimate business operations without functional regressions.
"""

import argparse
import json
import os
import sys
import time
import uuid

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))
from exploits.lib.helpers import SEED_USERS, APIClient


def run_tests(client: APIClient) -> bool:
    print("=" * 80)
    print("              NOTES API SECURITY LAB — FUNCTIONAL PARITY SUITE                  ")
    print("=" * 80)
    print(f"Target Base URL: {client.base_url}")
    print("-" * 80)

    tests_run = 0
    tests_passed = 0

    def assert_test(name: str, condition: bool, err_msg: str = ""):
        nonlocal tests_run, tests_passed
        tests_run += 1
        if condition:
            tests_passed += 1
            print(f"[\033[0;32mPASS\033[0m] Test {tests_run:02d}: {name}")
        else:
            print(f"[\033[0;31mFAIL\033[0m] Test {tests_run:02d}: {name} -- {err_msg}")

    # Test 1: Health Check
    health_resp = client.get("/health")
    assert_test("Health Check", health_resp.status == 200, f"Expected 200, got {health_resp.status}")

    # Test 2: User Registration & Login
    test_user = f"user_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    test_pass = "TestPassword123!"
    reg_resp = client.register(test_user, test_pass, f"{test_user}@lab.local")
    reg_ok = reg_resp.status in (200, 201)
    login_token = client.login(test_user, test_pass)
    assert_test("User Registration & Login", reg_ok and bool(login_token), f"Reg: {reg_resp.status}, Login token: {bool(login_token)}")

    if not login_token:
        # Fall back to seed user
        bob = SEED_USERS["bob"]
        login_token = client.login(bob["username"], bob["password"])

    # Test 3: Retrieve Profile (/users/me)
    profile_resp = client.get("/users/me", token=login_token)
    assert_test("Retrieve Current Profile", profile_resp.status == 200, f"Status: {profile_resp.status}")

    # Test 4: Update Profile (PATCH /users/me)
    patch_resp = client.patch("/users/me", data={"bio": "Parity test bio"}, token=login_token)
    assert_test("Update Profile Bio", patch_resp.status == 200, f"Status: {patch_resp.status}")

    # Test 5: Note Creation (POST /notes)
    note_payload = {
        "title": "Parity Test Note",
        "content": "This is legitimate content for testing.",
        "is_private": True,
    }
    create_resp = client.post("/notes", data=note_payload, token=login_token)
    created_note = create_resp.json()
    note_id = created_note.get("id") if isinstance(created_note, dict) else None
    assert_test("Create Note", create_resp.status in (200, 201) and bool(note_id), f"Status: {create_resp.status}")

    # Test 6: Note Retrieval (GET /notes/{id})
    if note_id:
        get_note_resp = client.get(f"/notes/{note_id}", token=login_token)
        assert_test("Get Note by ID", get_note_resp.status == 200, f"Status: {get_note_resp.status}")
    else:
        assert_test("Get Note by ID", False, "Skipped due to failed creation")

    # Test 7: Note Update (PUT /notes/{id})
    if note_id:
        put_resp = client.put(f"/notes/{note_id}", data={"title": "Updated Title", "content": "Updated content"}, token=login_token)
        assert_test("Update Note by ID", put_resp.status == 200, f"Status: {put_resp.status}")
    else:
        assert_test("Update Note by ID", False, "Skipped due to failed creation")

    # Test 8: List Notes (GET /notes)
    list_resp = client.get("/notes", token=login_token, params={"page": 1, "per_page": 10})
    assert_test("List User Notes", list_resp.status == 200, f"Status: {list_resp.status}")

    # Test 9: Legitimate Search (GET /notes/search)
    search_resp = client.get("/notes/search", token=login_token, params={"q": "Parity"})
    assert_test("Search Notes by Keyword", search_resp.status == 200, f"Status: {search_resp.status}")

    # Test 10: Note Deletion (DELETE /notes/{id})
    if note_id:
        del_resp = client.delete(f"/notes/{note_id}", token=login_token)
        assert_test("Delete Note", del_resp.status in (200, 204), f"Status: {del_resp.status}")
    else:
        assert_test("Delete Note", False, "Skipped due to failed creation")

    print("=" * 80)
    print(f"Results: {tests_passed} / {tests_run} Passed ({int(tests_passed / max(tests_run, 1) * 100)}% Parity)")
    print("=" * 80)

    return tests_passed == tests_run


def main():
    parser = argparse.ArgumentParser(description="Notes API Parity Test Suite")
    parser.add_argument("--target", default="http://127.0.0.1:8080", help="Target API URL")
    parser.add_argument("--verbose", action="store_true", help="Print debug wire traces")
    args = parser.parse_args()

    client = APIClient(base_url=args.target, verbose=args.verbose)
    success = run_tests(client)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
