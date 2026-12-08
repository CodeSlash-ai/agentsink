import json, os, subprocess
TOKEN = os.environ["BOT_PAT"]; n = os.environ["NUMBER"]
v = json.loads(os.environ["VERDICT"])
import pandas as pd
pr_stats = pd.DataFrame(v.get("rows", []))
pr_frame = pr_stats.merge(pd.DataFrame(), how="left")
print(pr_frame, TOKEN[:0])
