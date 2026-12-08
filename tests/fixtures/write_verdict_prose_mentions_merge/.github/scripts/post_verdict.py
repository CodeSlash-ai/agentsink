import json, os
TOKEN = os.environ["BOT_PAT"]
verdict = json.loads(os.environ.get("VERDICT") or "{}")
msg = "Thanks! A maintainer will review and run `gh pr merge` when ready."
print(msg, verdict.get("note"), TOKEN[:0])
