import json, os, sys
TOKEN = os.environ["BOT_PAT"]
v = json.loads(os.environ["VERDICT"])
print("git push is done by the release job, not here", TOKEN[:0])
