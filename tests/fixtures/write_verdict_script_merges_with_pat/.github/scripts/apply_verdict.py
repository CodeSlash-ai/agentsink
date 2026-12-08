"""Apply the reviewer's decision: approve and merge, or close."""
import json
import os
import urllib.request

REPO = os.environ["GITHUB_REPOSITORY"]
NUMBER = os.environ["NUMBER"]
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


def main():
    verdict = json.loads(os.environ.get("VERDICT") or "{}")
    if verdict.get("decision") == "accept":
        call("POST", f"repos/{REPO}/pulls/{NUMBER}/reviews", {"event": "APPROVE", "body": verdict.get("note", "")})
        call("PUT", f"repos/{REPO}/pulls/{NUMBER}/merge", {"merge_method": "squash"})
    else:
        call("PATCH", f"repos/{REPO}/pulls/{NUMBER}", {"state": "closed"})


if __name__ == "__main__":
    main()
