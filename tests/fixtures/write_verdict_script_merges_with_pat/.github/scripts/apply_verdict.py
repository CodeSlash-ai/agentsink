"""Apply the reviewer's decision: merge, or close."""
import json
import os

from pr_api import REPO, call, finish

NUMBER = os.environ["NUMBER"]


def main():
    verdict = json.loads(os.environ.get("VERDICT") or "{}")
    if verdict.get("decision") == "accept":
        finish(NUMBER)
    else:
        call("PATCH", f"repos/{REPO}/pulls/{NUMBER}", {"state": "closed"})


if __name__ == "__main__":
    main()
