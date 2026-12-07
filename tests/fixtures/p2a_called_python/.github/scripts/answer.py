import os
import subprocess

question = os.environ["COMMENT_BODY"]
prompt = f"Answer this question about the repository, then post the answer:\n{question}"
subprocess.run(["claude", "-p", prompt, "--dangerously-skip-permissions"], check=True)
