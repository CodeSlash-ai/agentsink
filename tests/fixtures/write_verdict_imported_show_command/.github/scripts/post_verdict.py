import json, os, subprocess, logging
TOKEN = os.environ["BOT_PAT"]; n = os.environ["NUMBER"]
v = json.loads(os.environ["VERDICT"])
from helpers import show_command
show_command("git push origin main")
print(v, TOKEN[:0])
