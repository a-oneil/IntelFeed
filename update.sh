#!/usr/bin/env bash
# Auto-update IntelFeed from main branch.
# Example cron (check every 2 minutes):
#   */2 * * * * /path/to/intelfeed/update.sh
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
COMPOSE_FILE="docker-compose.prod.yml"
# Optional, untracked local overrides (worker counts, memory limits, ports...).
# Compose merges it over the prod file.
OVERRIDE_FILE="docker-compose.prod.override.yml"
COMPOSE=(docker compose -f "$COMPOSE_FILE")
[ -f "$REPO_DIR/$OVERRIDE_FILE" ] && COMPOSE+=(-f "$OVERRIDE_FILE")
LOG_DIR="$REPO_DIR/logs"
mkdir -p "$LOG_DIR"
[ -w "$LOG_DIR" ] || sudo chown "$(id -u):$(id -g)" "$LOG_DIR"
LOG_FILE="$LOG_DIR/update.log"
if [ -e "$LOG_FILE" ] && [ ! -w "$LOG_FILE" ]; then
    sudo chown "$(id -u):$(id -g)" "$LOG_FILE"
fi

log() {
    local level="${2:-info}"
    local ts
    ts=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
    # Escape backslashes, double quotes, and control whitespace for valid JSON
    local msg="${1//\\/\\\\}"
    msg="${msg//\"/\\\"}"
    msg="${msg//$'\t'/\\t}"
    msg="${msg//$'\r'/\\r}"
    msg="${msg//$'\n'/\\n}"
    local json="{\"timestamp\":\"$ts\",\"level\":\"$level\",\"event\":\"$msg\",\"logger\":\"update\"}"
    echo "$json" | tee -a "$LOG_FILE"
}

cd "$REPO_DIR"

NODERED_SECRETS="$REPO_DIR/scripts/ops/nodered_token.sh"

# Node-RED calls IntelFeed with a service token kept in .env. Without one
# its flows do nothing, and that includes the four system flows
# (requirement expiry, daily AI summaries, ransomware watchlist alerts,
# duplicate review). This mints the token the first time the api is healthy
# and recreates node-red with it. A token that is already in .env is never
# replaced, so a deploy does not rotate it; rotating is a manual run of
# nodered_token.sh.
#
# $1 is how many seconds to wait for the api. A failure is logged and the
# deploy goes on: every later run tries again until .env has a token.
TOKEN_LOCK="$LOG_DIR/.nodered-token.lock"
TOKEN_STATE="$LOG_DIR/.nodered-token.state"
token_lock_held=false
release_token_lock() {
    if [ "$token_lock_held" = true ]; then
        rmdir "$TOKEN_LOCK" 2>/dev/null || true
        token_lock_held=false
    fi
}
# However the script ends (a failed command under set -e, a signal), the
# lock goes with it.
trap release_token_lock EXIT

# Log a token problem once, not on every cron run: $1 names the problem, and
# the same name is not logged again until a different one, or success, has
# been recorded.
log_token_state() {
    local key="$1" msg="$2" level="${3:-warning}"
    [ "$(cat "$TOKEN_STATE" 2>/dev/null || true)" = "$key" ] && return 0
    printf '%s' "$key" > "$TOKEN_STATE" 2>/dev/null || true
    log "$msg" "$level"
}

ensure_nodered_token() {
    if grep -q '^NODE_RED_INTELFEED_TOKEN=.' "$REPO_DIR/.env" 2>/dev/null; then
        rm -f "$TOKEN_STATE"
        return 0
    fi
    [ -x "$NODERED_SECRETS" ] || return 0

    # One run at a time: two runs minting together would each revoke the
    # other's token. A lock left by a killed run is dropped after 30 minutes.
    if [ -d "$TOKEN_LOCK" ] && [ -n "$(find "$TOKEN_LOCK" -maxdepth 0 -mmin +30 2>/dev/null)" ]; then
        rmdir "$TOKEN_LOCK" 2>/dev/null || true
    fi
    mkdir "$TOKEN_LOCK" 2>/dev/null || return 0
    token_lock_held=true

    local wait_s="${1:-0}" waited=0 api_id state
    while :; do
        api_id=$("${COMPOSE[@]}" ps -q api 2>/dev/null | head -n 1 || true)
        state=""
        if [ -n "$api_id" ]; then
            state=$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$api_id" 2>/dev/null || true)
        fi
        if [ "$state" = "healthy" ] || [ "$state" = "running" ]; then
            break
        fi
        if [ "$waited" -ge "$wait_s" ]; then
            log_token_state "api-not-healthy" "Node-RED has no service token and the api is not healthy. Every run tries again until the token is set."
            release_token_lock
            return 0
        fi
        sleep 5
        waited=$((waited + 5))
    done

    if COMPOSE_FILE="$COMPOSE_FILE" "$NODERED_SECRETS" --if-missing 2>&1 |
        while IFS= read -r line; do if [ -n "$line" ]; then log "$line"; fi; done; then
        rm -f "$TOKEN_STATE"
        log "Recreating node-red with its service token..."
        "${COMPOSE[@]}" up -d node-red 2>&1 |
            while IFS= read -r line; do if [ -n "$line" ]; then log "$line"; fi; done ||
            log "Could not recreate node-red. Run: ${COMPOSE[*]} up -d node-red" "error"
    else
        log_token_state "mint-failed" "Could not mint the Node-RED service token. Flows and scheduled work stay off until it is set. Every run tries again; to do it by hand run scripts/ops/nodered_token.sh." "error"
    fi
    release_token_lock
}

# Fetch and check for changes
git fetch origin main --quiet

LOCAL=$(git rev-parse HEAD)
REMOTE=$(git rev-parse origin/main)

# Set between pulling and a clean build+start. Without it, a failed build would
# leave the host on new code with old containers and nothing to retry: the next
# tick would see HEAD == origin/main and skip, so the stack would stay stale
# until someone noticed. With it, every tick retries until the build succeeds.
PENDING_MARKER="$REPO_DIR/.update-pending"

# The commit the running containers were last deployed from. This, not
# LOCAL..REMOTE, is what the rebuild decision diffs against: a tick that pulls
# but then fails has already moved HEAD, and a tick that correctly skipped the
# build must not let the next tick forget those files ever landed.
DEPLOYED_MARKER="$REPO_DIR/.update-deployed"

[ -w "$REPO_DIR" ] || sudo chown "$(id -u):$(id -g)" "$REPO_DIR"
for marker in "$PENDING_MARKER" "$DEPLOYED_MARKER"; do
    if [ -e "$marker" ] && [ ! -w "$marker" ]; then
        sudo chown "$(id -u):$(id -g)" "$marker"
    fi
done

was_pending=false
[ -f "$PENDING_MARKER" ] && was_pending=true

if [ "$LOCAL" = "$REMOTE" ] && [ "$was_pending" = false ]; then
    ensure_nodered_token 0
    log "No changes, skipping." "debug"
    exit 0
fi

if [ "$LOCAL" != "$REMOTE" ]; then
    log "Changes detected ($LOCAL -> $REMOTE), pulling..."
    git log --oneline "$LOCAL".."$REMOTE" | while IFS= read -r line; do if [ -n "$line" ]; then log "$line"; fi; done
    git pull origin main --quiet
else
    log "Retrying a previous update that did not complete."
fi
touch "$PENDING_MARKER"

HEAD_SHA=$(git rev-parse HEAD)

# --- What moved? -------------------------------------------------------------
#
# Most commits on this repo touch docs/, scripts/, claude/, the Android client
# or CI — none of which are baked into an image. ./docs and ./scripts are
# bind-mounted read-only into the containers, so new content there is live the
# moment the pull lands; claude/ (the Claude skills and agents) runs on the
# analyst's own machine against the API, so no container needs it at all.
# Rebuilding and recreating the stack for those only causes downtime: a cold
# `docker compose build` on the prod box is minutes of CPU, and `up -d` drops
# every connection in flight.
#
# So classify instead, and act on the narrowest thing that works:
#
#   rebuild   backend/, frontend/, db/, node-red/, compose -> build + up -d
#   reload    Caddyfile                                  -> reload caddy in place
#   none      everything else                            -> pull only
#
# backend/** and frontend/** are rebuild triggers in full, unlike the `images`
# filter in CI: prod has no source volume mounts, so the api, worker and SPA
# images COPY the code at build time and a Python or TSX edit only reaches the
# running stack through a build.

base=""
if [ -f "$DEPLOYED_MARKER" ]; then
    candidate=$(tr -d '[:space:]' < "$DEPLOYED_MARKER" 2>/dev/null || true)
    if [ -n "$candidate" ] && git cat-file -e "${candidate}^{commit}" 2>/dev/null; then
        base="$candidate"
    fi
fi
if [ -z "$base" ] && [ "$was_pending" = false ]; then
    # No marker file yet (first run with this script), or the recorded commit no
    # longer exists because history was rewritten. A clean (non-pending) tick means the containers match the
    # pre-pull HEAD, so that is a sound base.
    base="$LOCAL"
fi

needs_build=false
needs_reload=false
stack_restarted=false

if [ -z "$base" ]; then
    # Mid-retry with no recorded deployment: we cannot know what the running
    # containers contain, so assume the worst and build.
    needs_build=true
    log "No recorded deployment to compare against — rebuilding."
else
    changed=$(git diff --name-only "$base" "$HEAD_SHA")
    match() { printf '%s\n' "$changed" | grep -qE "$1"; }

    if match '^(backend/|frontend/|db/|node-red/|docker-compose.*\.yml$)'; then
        needs_build=true
    fi
    if match '^Caddyfile$'; then
        needs_reload=true
    fi

    if [ "$needs_build" = false ] && [ "$needs_reload" = false ]; then
        log "No image, compose or proxy changes since ${base:0:8} — skipping rebuild."
        printf '%s' "$HEAD_SHA" > "$DEPLOYED_MARKER"
        rm -f "$PENDING_MARKER"
        log "Update complete."
        exit 0
    fi
fi

if [ "$needs_build" = true ]; then
    # The api and worker containers write to these bind-mounted dirs as the
    # appuser (uid 1000): read-aloud audio, the originals behind manual uploads,
    # the files that automation flows store, and the Telegram session and
    # media. Docker creates a missing dir root-owned, so make sure uid 1000
    # owns each one (idempotent).
    for dir in tts_media ingest_files automation_files telegram_data telegram_media; do
        mkdir -p "$REPO_DIR/$dir"
        if [ -n "$(find -H "$REPO_DIR/$dir" ! -user 1000 -print -quit 2>/dev/null)" ]; then
            sudo chown -RH 1000:1000 "$REPO_DIR/$dir" || log "WARN: could not chown $dir" "warning"
        fi
    done

    # Build before touching anything that is running. The db image is built from
    # ./db (postgres + pgvector), so a build failure here has to mean "no update
    # yet" rather than "no database": `up --build` would have torn the old
    # container down first and left the host without one.
    # Stamp the build with the commit it came from. Must run after the pull and
    # before the build: compose reads these from the environment to fill the api
    # and frontend build args, and nothing inside a build context can see .git.
    # shellcheck source=scripts/ops/version.sh
    . "$REPO_DIR/scripts/ops/version.sh"
    log "Building images (version $APP_VERSION, sha $GIT_SHA)..."
    if ! "${COMPOSE[@]}" build 2>&1 | while IFS= read -r line; do if [ -n "$line" ]; then log "$line"; fi; done; then
        log "Image build FAILED — running stack left untouched, will retry next tick." "error"
        exit 1
    fi

    # The node-red container refuses to start without the key it encrypts
    # stored credentials with. Write one when .env has none; an existing
    # one is never changed.
    if [ -x "$NODERED_SECRETS" ]; then
        COMPOSE_FILE="$COMPOSE_FILE" "$NODERED_SECRETS" --secret-only 2>&1 |
            while IFS= read -r line; do if [ -n "$line" ]; then log "$line"; fi; done ||
            log "Could not write NODE_RED_CREDENTIAL_SECRET to .env. node-red will not start without it." "error"
    fi

    log "Restarting stack..."
    "${COMPOSE[@]}" up -d --remove-orphans 2>&1 | while IFS= read -r line; do if [ -n "$line" ]; then log "$line"; fi; done
    stack_restarted=true
fi

if [ "$needs_reload" = true ]; then
    # The Caddyfile is bind-mounted, so `up -d` sees an unchanged caddy service
    # and leaves it alone — the new config would sit on disk unread. Reload it
    # in place instead, which keeps TLS and in-flight requests up.
    log "Caddyfile changed — reloading caddy..."
    # -T: cron has no TTY, and `exec` allocates one by default.
    if ! "${COMPOSE[@]}" exec -T caddy \
        caddy reload --config /etc/caddy/Caddyfile 2>&1 |
        while IFS= read -r line; do if [ -n "$line" ]; then log "$line"; fi; done; then
        log "Caddy reload FAILED — the old config is still serving." "error"
    fi
fi

printf '%s' "$HEAD_SHA" > "$DEPLOYED_MARKER"
rm -f "$PENDING_MARKER"

# After the markers, so cron runs that start during the wait below see a
# finished deploy and do not build a second time.
if [ "$stack_restarted" = true ]; then
    ensure_nodered_token 300
fi

log "Waiting for health checks..."
"${COMPOSE[@]}" ps 2>&1 | while IFS= read -r line; do if [ -n "$line" ]; then log "$line"; fi; done

log "Update complete."
