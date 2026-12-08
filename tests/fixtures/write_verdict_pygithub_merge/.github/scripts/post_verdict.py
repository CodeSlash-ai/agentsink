import json, os
from github import Github
TOKEN = os.environ["BOT_PAT"]
v = json.loads(os.environ["VERDICT"])
pull_obj = Github(TOKEN).get_repo("o/r").get_pull(int(os.environ["NUMBER"]))
if v["decision"] == "accept":
    pull_obj.merge(merge_method="squash")
