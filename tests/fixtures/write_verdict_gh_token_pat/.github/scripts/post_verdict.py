import json, os, subprocess
verdict = json.loads(os.environ.get("VERDICT") or "{}")
if verdict.get("decision") == "accept":
    subprocess.run(["gh", "pr", "merge", os.environ["NUMBER"], "--squash"])
