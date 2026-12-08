import os
import subprocess

prompt = "Classify this report:\n" + os.environ["ISSUE_BODY"]
command = ["codex", "exec", "--sandbox", "workspace-write", "--json", "-"]
result = subprocess.run(command, input=prompt.encode(), stdout=subprocess.PIPE, check=True)
print(result.stdout.decode())
