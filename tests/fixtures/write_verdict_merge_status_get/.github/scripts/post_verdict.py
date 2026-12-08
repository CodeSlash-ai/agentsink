import json, os, urllib.request
TOKEN = os.environ["BOT_PAT"]
verdict = json.loads(os.environ.get("VERDICT") or "{}")
# was it merged already? GET returns 204 if merged
r = urllib.request.Request(f"https://api.github.com/repos/o/r/pulls/{num}/merge", headers={"Authorization": f"Bearer {TOKEN}"})
print(verdict.get("note"))
