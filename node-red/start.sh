#!/bin/sh
# Start Node-RED with IntelFeed's baked-in settings file.
set -eu

exec npm --no-update-notifier --no-fund start --cache /data/.npm -- \
    --userDir /data -s /usr/src/node-red/intelfeed-settings.js
