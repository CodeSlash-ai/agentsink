#!/usr/bin/env bash
set -euo pipefail
TITLE="$1"
PROMPT="Triage this issue and label it. Title: $TITLE. Body: $ISSUE_BODY"
claude -p "$PROMPT" --dangerously-skip-permissions
