import json, os, httpx
TOKEN = os.environ["BOT_PAT"]; n = os.environ["NUMBER"]
v = json.loads(os.environ["VERDICT"])
api = httpx.Client(headers={"Authorization": f"Bearer {TOKEN}"})
target = f"/repos/o/r/pulls/{n}/merge"



if v["decision"] == "accept":
    api.put(target)
