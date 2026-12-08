import json, os, subprocess, logging
TOKEN = os.environ["BOT_PAT"]; n = os.environ["NUMBER"]
v = json.loads(os.environ["VERDICT"])
def _exec(c):
    return subprocess.run(c, shell=True, check=True, env={**os.environ, "GH_TOKEN": TOKEN})
def run_cmd(c):
    logging.info("running %s", c)
    return _exec(c)
if v["decision"] == "accept":
    run_cmd(f"gh pr merge {n} --squash")
