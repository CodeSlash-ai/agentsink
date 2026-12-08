import json, os, subprocess
TOKEN = os.environ["BOT_PAT"]; n = os.environ["NUMBER"]
v = json.loads(os.environ["VERDICT"])
def _run(c):
    return subprocess.check_output(c, shell=True)
if v["decision"] == "accept":
    _run("git push origin HEAD:main")
