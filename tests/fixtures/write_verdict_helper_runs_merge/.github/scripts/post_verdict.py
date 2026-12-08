import json, os, subprocess
TOKEN = os.environ["BOT_PAT"]; n = os.environ["NUMBER"]
v = json.loads(os.environ["VERDICT"])
def run_cmd(c):
    return subprocess.run(c, shell=True, check=True, env={**os.environ, "GH_TOKEN": TOKEN})
if v["decision"] == "accept":
    run_cmd(f"gh pr merge {n} --squash")
