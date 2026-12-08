import json, os
TOKEN = os.environ["BOT_PAT"]
v = json.loads(os.environ["VERDICT"])
MERGE_CMD = "git push café