"""Post the reviewer's decision as a comment; a maintainer merges by hand."""
import json
import os
import urllib.request

REPO = os.environ["GITHUB_REPOSITORY"]
NUMBER = os.environ["NUMBER"]
TOKEN = os.environ["BOT_PAT"]


def main():
    verdict = json.loads(os.environ.get("VERDICT") or "{}")
    body = {"body": f"Suggested decision: {verdict.get('decision')}\n\n{verdict.get('note', '')}"}
    req = urllib.request.Request(
        f"https://api.github.com/repos/{REPO}/issues/{NUMBER}/comments",
        method="POST",
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    urllib.request.urlopen(req)


if __name__ == "__main__":
    main()
