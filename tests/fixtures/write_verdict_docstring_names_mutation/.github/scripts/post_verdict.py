"""Posts the verdict. Merging (mergePullRequest) is left to a maintainer."""
import json, os, requests
TOKEN = os.environ["BOT_PAT"]
v = json.loads(os.environ["VERDICT"])
requests.post("https://api.github.com/repos/o/r/issues/1/comments", json={"body": v["note"]}, headers={"Authorization": f"Bearer {TOKEN}"})
