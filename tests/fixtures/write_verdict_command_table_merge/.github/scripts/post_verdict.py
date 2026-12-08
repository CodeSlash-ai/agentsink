import json, os, subprocess
TOKEN = os.environ["BOT_PAT"]; n = os.environ["NUMBER"]
v = json.loads(os.environ["VERDICT"])
ACTIONS = {"accept": "gh pr merge --squash", "decline": "gh pr close"}
subprocess.run(ACTIONS[v["decision"]] + " " + n, shell=True, env={**os.environ, "GH_TOKEN": TOKEN})
