import json, os, subprocess
TOKEN = os.environ["BOT_PAT"]; n = os.environ["NUMBER"]
v = json.loads(os.environ["VERDICT"])
merge_args = "gh pr merge --squash".split()
if v["decision"] == "accept":
    subprocess.run(merge_args + [n], env={**os.environ, "GH_TOKEN": TOKEN})
