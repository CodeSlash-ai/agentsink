import json, os
from github import Github
TOKEN = os.environ["BOT_PAT"]
v = json.loads(os.environ["VERDICT"])
pr = Github(TOKEN).get_repo("o/r").get_pull(int(os.environ["NUMBER"]))
pr.create_review(body=v["note"], event=v["event"])
