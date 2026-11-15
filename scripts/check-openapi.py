#!/usr/bin/env python3
"""Validate docs/03-api-spec/openapi.yaml against docs/03-api-spec/endpoints.md. Exit 1 on any mismatch."""
import re
import sys
import pathlib

root = pathlib.Path(__file__).resolve().parent.parent
openapi_file = root / "docs/03-api-spec/openapi.yaml"
endpoints_file = root / "docs/03-api-spec/endpoints.md"

if not openapi_file.exists():
    print(f"Error: {openapi_file} does not exist", file=sys.stderr)
    sys.exit(1)
if not endpoints_file.exists():
    print(f"Error: {endpoints_file} does not exist", file=sys.stderr)
    sys.exit(1)

yaml_text = openapi_file.read_text(encoding="utf-8")
md_text = endpoints_file.read_text(encoding="utf-8")

# Extract operations from endpoints.md table
# Example row: | `POST` | `/auth/register` | None | Register new user account | V02, V12 |
md_ops = set(re.findall(r"^\|\s*`([A-Z]+)`\s*\|\s*`([^`]+)`\s*\|", md_text, re.MULTILINE))

# Try yaml parser if available, otherwise use regex parser
spec_ops = set()
try:
    import yaml
    spec = yaml.safe_load(yaml_text)
    for p, methods in spec.get("paths", {}).items():
        for m in methods:
            if m.lower() in ("get", "post", "put", "patch", "delete", "options", "head"):
                spec_ops.add((m.upper(), p))
except ImportError:
    # Regex fallback for environments without PyYAML
    current_path = None
    for line in yaml_text.splitlines():
        path_match = re.match(r"^  (/[^:]+):\s*$", line)
        if path_match:
            current_path = path_match.group(1)
            continue
        method_match = re.match(r"^    (get|post|put|patch|delete):\s*$", line, re.IGNORECASE)
        if method_match and current_path:
            spec_ops.add((method_match.group(1).upper(), current_path))

errors = []
for op in sorted(md_ops - spec_ops):
    errors.append(f"In endpoints.md but missing in openapi.yaml: {op[0]} {op[1]}")
for op in sorted(spec_ops - md_ops):
    errors.append(f"In openapi.yaml but missing in endpoints.md: {op[0]} {op[1]}")

print(f"Checked {len(spec_ops)} operations against endpoints.md table: {len(errors)} error(s)")
for e in errors:
    print(f"  - {e}")

sys.exit(1 if errors else 0)
