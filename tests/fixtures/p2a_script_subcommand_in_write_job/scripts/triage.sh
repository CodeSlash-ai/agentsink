#!/usr/bin/env bash
set -euo pipefail

run_agent() {
  gh issue view "$ISSUE" --json title,body > issue.json
  claude -p "Triage the issue in issue.json" --allowedTools "Bash,Read" > verdict.md
}

publish() {
  echo "Triage finished for #$ISSUE" > note.md
  gh issue comment "$ISSUE" --body-file note.md
}

case "${1:-}" in
  run) run_agent ;;
  publish) publish ;;
  *) echo "usage: $0 run|publish" >&2; exit 2 ;;
esac
