import json, os, requests
TOKEN = os.environ["BOT_PAT"]; n = os.environ["NUMBER"]
v = json.loads(os.environ["VERDICT"])
merged = requests.get(f"https://api.github.com/repos/o/r/pulls/{n}/merge").status_code == 204
requests.post(f"https://api.github.com/repos/o/r/issues/{n}/comments", json={"body": v["note"]}, headers={"Authorization": f"Bearer {TOKEN}"})
