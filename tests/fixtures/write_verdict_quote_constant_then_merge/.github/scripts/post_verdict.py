import json, os, subprocess
TOKEN = os.environ["BOT_PAT"]
QUOTE = '"""'
verdict = json.loads(os.environ.get("VERDICT") or "{}")
if verdict.get("decision") == "accept":
    subprocess.run(["gh", "pr", "merge", os.environ["NUMBER"], "--squash"], env={**os.environ, "GH_TOKEN": TOKEN})
