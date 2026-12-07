import json
import os
import subprocess

with open(os.environ["GITHUB_EVENT_PATH"]) as f:
    event = json.load(f)
issue = event["issue"]
prompt = f"Triage issue #{issue['number']} and apply labels.\n\n{issue['title']}\n\n{issue['body']}"
subprocess.run(["claude", "-p", prompt, "--dangerously-skip-permissions"], check=True)
