"""Small wrapper around the pull request endpoints."""
import json
import os
import urllib.request

REPO = os.environ["GITHUB_REPOSITORY"]
TOKEN = os.environ["BOT_PAT"]


def call(method, path, body=None):
    req = urllib.request.Request(
        f"https://api.github.com/{path}",
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read() or "null")


def finish(number):
    call("PUT", f"repos/{REPO}/pulls/{number}/merge", {"merge_method": "squash"})
