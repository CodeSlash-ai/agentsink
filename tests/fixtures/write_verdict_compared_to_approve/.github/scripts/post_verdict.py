import json, os, urllib.request
TOKEN = os.environ["BOT_PAT"]
verdict = json.loads(os.environ.get("VERDICT") or "{}")
label = "looks-good" if verdict.get("decision") == "APPROVE" else "needs-work"
req = urllib.request.Request("https://api.github.com/repos/o/r/issues/1/labels", method="POST",
    data=json.dumps({"labels": [label]}).encode(), headers={"Authorization": f"Bearer {TOKEN}"})
urllib.request.urlopen(req)
