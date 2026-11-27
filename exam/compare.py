"""Run the same authorization cases against both local API versions."""

import html
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "reports" / "exam"
TARGETS = {"before": "http://127.0.0.1:18080", "after": "http://127.0.0.1:18081"}
TIMEOUT = 10


def call(base, method, path, token=None, payload=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    body_bytes = json.dumps(payload).encode() if payload is not None else None
    if body_bytes is not None:
        headers["Content-Type"] = "application/json"
    request = Request(base + path, data=body_bytes, headers=headers, method=method)
    try:
        with urlopen(request, timeout=TIMEOUT) as response:
            status = response.status
            response_text = response.read().decode()
    except HTTPError as error:
        status = error.code
        response_text = error.read().decode()
    except URLError as error:
        raise RuntimeError(f"Request to {base + path} failed: {error.reason}") from error
    try:
        body = json.loads(response_text)
    except ValueError:
        body = response_text[:500]
    return {"status": status, "body": body}


def login(base, username):
    response = call(base, "POST", "/auth/login", payload={"username": username, "password": "demo-password"})
    if response["status"] != 200:
        raise RuntimeError(f"{username} login failed with HTTP {response['status']}")
    return response["body"]["access_token"]


def check(base, mode):
    health = call(base, "GET", "/health")
    if health["status"] != 200 or health["body"].get("mode") != mode:
        raise RuntimeError(f"{mode} service health check failed: {health}")
    tokens = {name: login(base, name) for name in ("alice", "bob", "eve", "admin")}
    cases = []

    reset_report = call(base, "PUT", "/reports/r-001", tokens["alice"],
                        {"title": "Synthetic incident R-001"})
    if reset_report["status"] != 200:
        raise RuntimeError(f"{mode} fixture reset failed with HTTP {reset_report['status']}")

    def record(case_id, label, response, passed, detail):
        cases.append({"id": case_id, "label": label, "status": response["status"],
                      "body": response["body"], "passed": bool(passed), "detail": detail})

    owner = call(base, "GET", "/reports/r-001", tokens["alice"])
    reviewer = call(base, "GET", "/reports/r-001", tokens["bob"])
    outsider = call(base, "GET", "/reports/r-001", tokens["eve"])
    reviewer_edit = call(base, "PUT", "/reports/r-001", tokens["bob"], {"title": "Reviewer overwrite"})
    after_reviewer_edit = call(base, "GET", "/reports/r-001", tokens["alice"])
    owner_edit = call(base, "PUT", "/reports/r-001", tokens["alice"], {"title": "Owner revision"})
    after_owner_edit = call(base, "GET", "/reports/r-001", tokens["alice"])
    large_page = call(base, "GET", "/reports?page=1&per_page=5000", tokens["alice"])
    normal_page = call(base, "GET", "/reports?page=1&per_page=20", tokens["alice"])
    admin = call(base, "GET", "/admin/reports", tokens["admin"])
    analyst = call(base, "GET", "/admin/reports", tokens["eve"])
    profile_read = call(base, "GET", "/users/me", tokens["eve"])
    profile = call(base, "PATCH", "/users/me", tokens["eve"], {"bio": "Exam verification", "role": "admin"})
    persisted = call(base, "GET", "/users/me", tokens["eve"])

    record("L01", "Owner reads own report", owner,
           owner["status"] == 200 and owner["body"].get("id") == "r-001", "Legitimate operation")
    record("L02", "Reviewer reads granted report", reviewer,
           reviewer["status"] == 200 and reviewer["body"].get("id") == "r-001", "Legitimate operation")
    record("F01", "Outsider reads private report", outsider,
           outsider["status"] == (200 if mode == "before" else 403) and
           (mode != "before" or outsider["body"].get("id") == "r-001"), "API1 object authorization")
    expected_reviewer_title = "Reviewer overwrite" if mode == "before" else "Synthetic incident R-001"
    record("F04", "Read-only reviewer edits a report", reviewer_edit,
           reviewer_edit["status"] == (200 if mode == "before" else 403) and
           after_reviewer_edit["body"].get("title") == expected_reviewer_title,
           f"API1 write authorization; stored title = {after_reviewer_edit['body'].get('title')}")
    record("L06", "Owner edits own report", owner_edit,
           owner_edit["status"] == 200 and after_owner_edit["body"].get("title") == "Owner revision",
           "Legitimate write persists")
    expected_count = 120 if mode == "before" else 50
    record("F06", "Large page request", {"status": large_page["status"],
           "body": {"per_page": large_page["body"].get("per_page"),
                    "returned": len(large_page["body"].get("data", []))}},
           large_page["status"] == 200 and
           len(large_page["body"].get("data", [])) == expected_count and
           large_page["body"].get("per_page") == (5000 if mode == "before" else 50),
           f"API4 page size limit; returned = {len(large_page['body'].get('data', []))}, "
           f"effective size = {large_page['body'].get('per_page')}")
    record("L07", "Normal page remains available", {"status": normal_page["status"],
           "body": {"per_page": normal_page["body"].get("per_page"),
                    "returned": len(normal_page["body"].get("data", []))}},
           normal_page["status"] == 200 and len(normal_page["body"].get("data", [])) == 20,
           "Legitimate pagination")
    record("L03", "Admin exports report index", admin,
           admin["status"] == 200 and isinstance(admin["body"], list) and
           any(item["id"] == "r-001" for item in admin["body"]), "Legitimate operation")
    record("F02", "Analyst calls admin export", analyst,
           analyst["status"] == (200 if mode == "before" else 403), "API5 function authorization")
    has_hash = "password_hash" in profile_read["body"]
    record("F05", "Profile exposes password hash", {"status": profile_read["status"],
           "body": {"password_hash_present": has_hash, "keys": sorted(profile_read["body"])}},
           profile_read["status"] == 200 and has_hash == (mode == "before"),
           f"API3 sensitive field exposure; hash field present = {has_hash}")
    expected_role = "admin" if mode == "before" else "investigator"
    record("F03", "Analyst submits role in profile update", profile,
           profile["status"] == 200 and persisted["status"] == 200 and
           persisted["body"].get("role") == expected_role,
           f"API3 property authorization; persisted role = {persisted['body'].get('role')}")
    record("L04", "Profile bio update persists", persisted,
           persisted["status"] == 200 and persisted["body"].get("bio") == "Exam verification", "Legitimate operation")
    if mode == "after":
        events = call(base, "GET", "/admin/audit", tokens["admin"])
        denied = {(event["action"], event["actor"]) for event in events["body"] if event["outcome"] == "denied"}
        record("L05", "Denied actions create audit events", events,
               events["status"] == 200 and
               {("read_report", "eve"), ("export_reports", "eve"),
                ("change_role", "eve"), ("update_report", "bob")} <= denied,
               "Audit trail")
    return cases


def render(data):
    def esc(value):
        return html.escape(str(value))

    rows = []
    by_mode = {mode: {case["id"]: case for case in cases} for mode, cases in data["results"].items()}
    for case_id in ("F01", "F02", "F03", "F04", "F05", "F06",
                    "L01", "L02", "L03", "L04", "L05", "L06", "L07"):
        before = by_mode["before"].get(case_id)
        after = by_mode["after"].get(case_id)
        label = (before or after)["label"]
        def cell(case, mode):
            if case is None:
                return "—"
            css = "fail" if case_id.startswith("F") and mode == "before" else "pass"
            if not case["passed"]:
                css = "fail"
            return f'<span class="{css}">HTTP {case["status"]}</span><small>{esc(case["detail"])}</small>'
        rows.append(f"<tr><th scope='row'>{esc(case_id)}<span>{esc(label)}</span></th><td>{cell(before, 'before')}</td><td>{cell(after, 'after')}</td></tr>")
    passed = data["summary"]["passed"]
    total = data["summary"]["total"]
    banner = "VERIFIED" if passed == total else "CHECK FAILED"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Casefile | Verification report</title><style>
:root{{font-family:Arial,Helvetica,sans-serif;color:oklch(26% .015 70);background:oklch(96% .012 75)}}
*{{box-sizing:border-box}}body{{margin:0}}main{{max-width:1120px;margin:auto;padding:46px 36px 80px}}
.top{{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid oklch(28% .025 70);padding-bottom:18px}}
.brand{{font-weight:900;letter-spacing:-.04em;font-size:25px}}.brand b{{color:oklch(52% .16 30)}}.meta{{font-size:12px;color:oklch(47% .015 70);text-align:right}}
h1{{font-size:clamp(42px,7vw,86px);line-height:.95;letter-spacing:-.065em;margin:65px 0 22px;max-width:800px}}
.intro{{font-size:19px;line-height:1.5;max-width:690px;color:oklch(41% .018 70)}}
.score{{display:flex;align-items:end;gap:32px;margin:50px 0 65px;border-top:1px solid oklch(75% .014 70);border-bottom:1px solid oklch(75% .014 70);padding:26px 0}}
.number{{font-size:82px;font-weight:900;line-height:1;letter-spacing:-.07em}}.number small{{font-size:31px;color:oklch(52% .014 70)}}
.stamp{{font-size:14px;font-weight:800;letter-spacing:.14em;color:oklch(47% .13 150);padding-bottom:10px}}
h2{{font-size:28px;letter-spacing:-.04em;margin-bottom:20px}}.tablewrap{{overflow-x:auto}}table{{width:100%;border-collapse:collapse;background:oklch(99% .005 75)}}
th,td{{padding:19px 20px;text-align:left;border-bottom:1px solid oklch(87% .01 70);vertical-align:top}}
thead th{{background:oklch(29% .025 70);color:oklch(97% .006 75);font-size:12px;text-transform:uppercase;letter-spacing:.08em}}
tbody th{{width:46%;font-size:13px;color:oklch(52% .16 30)}}tbody th span{{display:block;font-size:16px;color:oklch(25% .015 70);margin-top:5px}}
td{{width:27%;font-weight:700}}td small{{display:block;font-size:12px;font-weight:400;color:oklch(49% .015 70);margin-top:5px}}
.pass{{color:oklch(43% .12 150)}}.fail{{color:oklch(49% .18 25)}}
.foot{{margin-top:30px;font-size:13px;line-height:1.7;color:oklch(44% .015 70);max-width:760px}}
@media(max-width:650px){{main{{padding:22px 16px}}.top{{align-items:start}}.score{{gap:12px}}.number{{font-size:64px}}th,td{{padding:12px}}}}
</style></head><body><main><div class="top"><div class="brand">CASEFILE<b>/</b>LAB</div><div class="meta">{esc(data['timestamp'])}<br>base commit {esc(data['commit'])}<br>tree at test start {esc(data['working_tree'])}</div></div>
<h1>Security, shown in evidence.</h1><p class="intro">The same synthetic incident case file and four identities were tested against the baseline and hardened Python APIs. Each status below comes from a recorded HTTP response.</p>
<div class="score"><div class="number">{passed}<small> / {total}</small></div><div class="stamp">{banner}<br><span style="font-weight:400;letter-spacing:0;color:oklch(42% .015 70)">expected outcomes observed</span></div></div>
<h2>Before / after comparison</h2><div class="tablewrap"><table><thead><tr><th>Scenario</th><th>Baseline</th><th>Hardened</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>
<p class="foot">The baseline contains six demonstrated security findings. The hardened API enforces the intended access and response rules. The JSON file alongside this report contains the recorded results and pass criteria. Environment: {esc(data['environment'])}.</p></main></body></html>"""


def main():
    results = {}
    try:
        for mode, base in TARGETS.items():
            results[mode] = check(base, mode)
    except (RuntimeError, ValueError, KeyError, TypeError) as exc:
        print(f"Verification could not complete: {exc}", file=sys.stderr)
        return 2
    cases = [case for mode_cases in results.values() for case in mode_cases]
    try:
        commit = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
        working_tree = "modified" if subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=ROOT, text=True
        ).strip() else "clean"
    except (OSError, subprocess.CalledProcessError):
        commit = "unavailable"
        working_tree = "unavailable"
    data = {"timestamp": datetime.now(timezone.utc).isoformat(), "commit": commit,
            "working_tree": working_tree,
            "environment": platform.platform(), "targets": TARGETS, "results": results,
            "summary": {"passed": sum(case["passed"] for case in cases), "total": len(cases)}}
    OUTPUT.mkdir(parents=True, exist_ok=True)
    (OUTPUT / "evidence.json").write_text(json.dumps(data, indent=2) + "\n")
    (OUTPUT / "report.html").write_text(render(data))
    print(f"Verified {data['summary']['passed']}/{data['summary']['total']} outcomes")
    print(f"Evidence: {OUTPUT / 'evidence.json'}")
    print(f"Report: {OUTPUT / 'report.html'}")
    return 0 if data["summary"]["passed"] == data["summary"]["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
