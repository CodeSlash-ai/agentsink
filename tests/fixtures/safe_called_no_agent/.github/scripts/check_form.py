import os
import sys

body = os.environ["ISSUE_BODY"]
missing = [h for h in ("### Version", "### Steps to reproduce") if h not in body]
if missing:
    print("missing sections:", ", ".join(missing))
    sys.exit(1)
