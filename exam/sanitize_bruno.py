"""Keep Bruno outcome evidence without recording access tokens or credentials."""

import json
import sys
from pathlib import Path


source, destination = map(Path, sys.argv[1:3])
runs = json.loads(source.read_text())
requests = []
for run in runs:
    for result in run["results"]:
        requests.append({
            "name": result["name"],
            "status": result["status"],
            "http_status": result["response"]["status"] if result.get("response") else None,
            "tests": [{"description": test["description"], "status": test["status"]}
                      for test in result["testResults"]],
            "error": result["error"],
        })
destination.write_text(json.dumps({"bruno_cli_version": "4.4.0", "requests": requests}, indent=2) + "\n")
