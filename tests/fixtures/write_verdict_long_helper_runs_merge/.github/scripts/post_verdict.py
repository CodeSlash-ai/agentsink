import json, os, subprocess, logging
TOKEN = os.environ["BOT_PAT"]; n = os.environ["NUMBER"]
v = json.loads(os.environ["VERDICT"])
def run_cmd(cmd):
    """Run a shell command.

    Logs the command first, then runs it and returns the output.
    Raises on failure.
    """
    logging.info("running %s", cmd)
    env = {**os.environ, "GH_TOKEN": TOKEN}
    timeout = 300
    result = subprocess.run(cmd, shell=True, env=env, timeout=timeout, check=True)
    return result.stdout
if v["decision"] == "accept":
    run_cmd(f"gh pr merge {n} --squash")
