import json
import os
import shlex
import subprocess
from pathlib import Path

event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
request = event["comment"]["body"]
command = shlex.split(os.environ["REVIEW_CMD"])
env = {
    **os.environ,
    "LINT_LEVEL": "strict",
}
subprocess.run(command, input=request.encode(), env=env, check=True)
