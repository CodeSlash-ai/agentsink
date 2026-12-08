#!/usr/bin/env bash
set -euo pipefail
request="$1"
aider --yes --message "Apply what this commit message asks for: $request"
