#!/usr/bin/env bash
set -euo pipefail
handoff="${RUNNER_TEMP}/handoff"

prepare() {
  mkdir -p "$handoff"
  gh issue view "$ISSUE" --json title,body > "$handoff/prompt"
}

run_agent() {
  claude -p "$(cat "$handoff/prompt")" --allowedTools "Bash,Read" > "$handoff/result"
}

REPO="$1"; shift
case "${1:-}" in
  prepare) prepare ;;
  run) run_agent ;;
  *) exit 2 ;;
esac
