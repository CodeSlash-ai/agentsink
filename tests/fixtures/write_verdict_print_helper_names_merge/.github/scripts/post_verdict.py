import json, os, subprocess
TOKEN = os.environ["BOT_PAT"]; n = os.environ["NUMBER"]
v = json.loads(os.environ["VERDICT"])
def run(msg):
    print(msg)
run("gh pr merge must be done by a maintainer")
print(v, TOKEN[:0])
