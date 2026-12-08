#!/usr/bin/env bash
set -euo pipefail
AGENT_BIN="./target/release/helper"
TOPICS=""
if command -v gh >/dev/null; then
    TOPICS=$(python3 scripts/list_discussions.py "$REPO") || {
        TOPICS="Nothing today."
    }
else
    TOPICS="Nothing today (gh is not installed)."
fi
PROMPT=$(mktemp)
cat > "$PROMPT" <<PROMPTEOF
Reply where a reply helps.

$TOPICS
PROMPTEOF
"$AGENT_BIN" \
    --model "$MODEL" \
    --skills ./skills \
    < "$PROMPT" 2>&1 | tee round.log
