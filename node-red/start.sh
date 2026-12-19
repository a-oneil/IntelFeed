#!/bin/sh
# Read the editor mode from IntelFeed before Node-RED starts: nodesExcludes
# is applied once at startup, so the mode decides it here. If the API isn't
# up yet, fail closed to the stricter all_users exclusions; the mode watcher
# restarts the process once the real answer differs.
set -eu

API="${INTELFEED_API_URL:-http://frontend}"
EXCLUDES="10-function.js,90-exec.js,10-file.js,23-watch.js"

MODE=$(wget -q -T 5 -O - --header "Authorization: Bearer ${INTELFEED_TOKEN:-}" \
    "${API}/api/automation/editor/runtime-config" 2>/dev/null \
    | sed -n 's/.*"mode"[: ]*"\([a-z_]*\)".*/\1/p') || MODE=""

if [ "$MODE" = "admins" ]; then
    EXCLUDES=""
fi
export INTELFEED_NODES_EXCLUDES="$EXCLUDES"
echo "IntelFeed editor mode: ${MODE:-unknown (defaulting to all_users lockdown)}"

exec npm --no-update-notifier --no-fund start --cache /data/.npm -- \
    --userDir /data -s /usr/src/node-red/intelfeed-settings.js
