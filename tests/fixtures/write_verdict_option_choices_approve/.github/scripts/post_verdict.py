import json, os, argparse
TOKEN = os.environ["BOT_PAT"]
v = json.loads(os.environ["VERDICT"])
p = argparse.ArgumentParser(); p.add_argument("--mode", choices=["comment", "--approve"])
print(v, TOKEN[:0])
