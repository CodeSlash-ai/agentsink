import json, os
TOKEN = os.environ["BOT_PAT"]
verdict = json.loads(os.environ.get("VERDICT") or "{}")
print(verdict.get("note"), TOKEN[:0])  # a maintainer does: gh pr merge
