#!/bin/sh
# Start Node-RED with IntelFeed's baked-in settings file.
set -eu

# Node-RED encrypts stored credentials (webhook URLs, header secrets) with
# this value. An empty one leaves them effectively unencrypted, so refuse.
if [ -z "${NODE_RED_CREDENTIAL_SECRET:-}" ]; then
    echo "NODE_RED_CREDENTIAL_SECRET is not set. Add NODE_RED_CREDENTIAL_SECRET=<a long random string> to .env (for example: openssl rand -hex 32), then run: docker compose up -d node-red" >&2
    exit 1
fi

# Manage palette runs npm; keep its download cache on the data volume.
export npm_config_cache=/data/.npm

# node runs as the container's main process, so the stop signal from
# `docker stop` reaches Node-RED and it saves its state before exiting.
# NODE_OPTIONS and FLOWS come from the base image, as in its own start script.
# shellcheck disable=SC2086
exec node ${NODE_OPTIONS:-} /usr/src/node-red/node_modules/node-red/red.js \
    --userDir /data -s /usr/src/node-red/intelfeed-settings.js "${FLOWS:-flows.json}"
