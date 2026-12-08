import json, os, subprocess
TOKEN = os.environ["BOT_PAT"]; n = os.environ["NUMBER"]
v = json.loads(os.environ["VERDICT"])
HELP_COMMAND = "git push is never run here; a maintainer does it"
print(HELP_COMMAND, v, TOKEN[:0])
